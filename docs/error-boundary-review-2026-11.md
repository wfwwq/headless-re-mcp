# 错误边界审查（2026-11）

这一轮把全库的宽捕获与类型抑制过了一遍。结论：绝大多数 `except Exception` 是**边界**，
是对的；真正该改的是非边界处的几处，以及一处会让 Ctrl-C 失效的地方。

## 数字

| 项目 | 审查前 | 审查后 | 说明 |
|------|--------|--------|------|
| `except Exception` | 125 | 121 | 4 处非边界收窄为具体异常 |
| `type: ignore` | 27 | 22 | 5 处改为 `cast` / Protocol / 私有包装类 |
| 新增 `except KeyboardInterrupt: raise` | 0 | 14 | 覆盖所有 service mixin 的单一入口 |

保留的 98 处宽捕获全部属于边界类：可选依赖探测（8）、第三方 SDK/RPC（44）、
外部进程与 CLI（8）、不可信输入解析（3）、后台线程与泵（4）、GUI/启动步骤（3）、
HTTP provider（1）、显式 best-effort 哨兵与部分结果（27）。每一处在代码里都有
为什么必须宽的注释，不再逐条抄到这里。

## Ctrl-C

`core/results.py` 的 `_failure` 过去把 `KeyboardInterrupt` 也转成错误信封，而 service
mixin 的 `except BaseException` 全部经过它——也就是说 100 多个工具调用路径在 Ctrl-C
时不会中断，而是返回 `internal_error`。现在 `_failure` 入口直接重抛，另有 13 处
循环/线程边界的显式 clause。`SystemExit` 保持原契约（工具里的 `sys.exit` 必须变成
信封，见 `test_tool_system_exit_cannot_terminate_server`）。

## 看起来像缺陷、当时没有改的十处

这些不是「错误处理写得不好」，而是**把未知当成了确定值**。单测目前钉住了「不抛」，
没有钉住「调用方看得出来」，所以改它们要连测试一起改，单独排期。

1. `backends/adb/client.py:210-235, 836` —— `_frida_server_visible` 探针失败返回
   `None`，而 `ensure_frida_server` 把 `None` 当「没在跑」，可能对已在运行的设备再启一份。
   应区分 unknown 与 false。
2. `backends/adb/client.py:243-246` —— 无法给 adbutils 设备对象挂 `open_transport` 时
   静默返回原对象，adbutils 的 600s 默认超时仍然生效，挂起上限丢失。
3. `backends/apk/client.py:242-247` —— `get_requested_permissions()` 失败时回退到
   declared，把「声明权限」冒充「请求权限」。
4. `backends/apk/client.py:256-259` —— `get_signature_names()` 失败被报成
   `v1_signed: false`，与真正未签名无法区分。
5. `backends/apk/client.py:281-288` —— 单个证书对象转换失败被 `continue` 跳过，
   结果没有 skipped 计数，部分列表看起来完整。
6. `backends/proxy/client.py:193-196` —— header 字节统计失败返回 0，该 flow 绕过内存预算。
7. `core/ui_uia.py:133-135` —— `GetChildren()` 失败返回 `children: []` 且
   `truncated: false`，树结构谎称完整。
8. `core/ui_uia.py:210-221` —— `set_value_uia` 的「回退」又重新 `GetValuePattern()`
   再调一次同样的 `SetValue`，第一次失败第二次只会同样失败，不是真正的 fallback。
9. `core/session.py:263-264` —— hydration 读库失败返回 0，没有告警；重启后会话静默消失。
10. `core/service_ui.py:205-206` —— 子窗口探针失败与「没有子窗口」不可区分，hint 静默消失。

共同修法：把返回值从「空值」改成显式的 `unknown`/`partial` 字段（部分接口已有
`truncated`/`note` 的约定），并让对应的契约测试断言这个字段，而不是断言「不抛」。

## 十处已修（2026-12）

原则没有变：能确定的地方给确定值，不能确定的地方给 `null` 加一个 `*_known`/`partial`
标志，不再用空值冒充答案。

| # | 位置 | 现在的返回 | 覆盖测试 |
|---|------|-----------|----------|
| 1 | `backends/adb/client.py` `ensure_frida_server` | ps 探针失败时 `running=null`、`state_known=false`，**不推送也不启动**；启动后仍看不到时区分「ps 说不存在」与「ps 失败」 | `test_ensure_frida_server_starts_nothing_when_the_probe_fails` 等 3 条 |
| 2 | `backends/adb/client.py` `_bind_open_transport` | 返回是否绑定成功；`_device` 记录并告警，`device.info`/`device.install`/`device.forward` 带 `timeout_bound` | `test_device_records_when_adbutils_keeps_its_own_timeout` 等 4 条 |
| 3 | `backends/apk/client.py` `permissions` | 回退到 declared 时 `requested_permissions_known=false` 并带 `note` | `test_permissions_falls_back...`、`test_apk_permissions_names_...` |
| 4 | `backends/apk/client.py` `certificates` | 签名块读不出时 `v1_signed=null`、`v1_signed_known=false`，不再报 `false` | `test_certificates_when_the_signing_block_will_not_enumerate` |
| 5 | `backends/apk/client.py` `certificates` | 转换失败的证书计入 `skipped_certificates`，并置 `partial` | `test_certificates_tolerate_missing_signatures_and_odd_certs` |
| 6 | `backends/proxy/client.py` `_headers_len` | 量不出时返回 `null`；这样的 flow 计入 `size_known=false` 且不保留原始 body | `test_recorder_marks_a_flow_whose_headers_cannot_be_measured` |
| 7 | `core/ui_uia.py` `build_uia_tree` | 节点带 `children_known`：查询失败时 `false` + `children_error`，到 `max_depth` 时 `false` + `children_stop="max_depth"`（深度截断不算 `partial`）；整棵树带 `partial` | `test_tree_walk_survives_a_children_query_crash`、`test_tree_walk_descends_within_depth_...` |
| 8 | `core/ui_uia.py` `set_value_uia` | 模式查询失败重试一次；`SetValue` 失败改走 `set_edit_text`，不再重复同一个调用 | `test_set_value_uses_the_edit_text_helper_when_setvalue_fails`、`..._without_a_second_setter_still_raises` |
| 9 | `core/session.py` `hydrate_persisted_sessions` | 读库失败写 `WARNING` 并带 traceback，返回 0 不再是静默事件 | `test_hydration_failure_is_logged_not_silent` |
| 10 | `core/service_ui.py` 窗口整理 | 子窗口探针失败时 `child_probe_failed=true`，hint 说明「空列表不等于没有窗口」 | `test_finalize_windows_tolerates_a_failing_child_probe` |

工具描述同步更新：`frida.server.ensure`（`state_known`）、`device.info` /
`device.install` / `device.forward`（`timeout_bound`）、`apk.permissions` /
`apk.certificates`（两个 `*_known`、`skipped_certificates`、`partial`）、
`ui.tree`（`children_known`、`partial`）、`ui.windows.list`（`child_probe_failed`）、
`proxy.flows`（`size_known`）。
