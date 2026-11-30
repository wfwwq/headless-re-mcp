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

## 看起来像缺陷、但本轮没有改的十处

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
