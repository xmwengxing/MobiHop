;; A1：agent-plugin world 的**最小正向夹具**。
;;
;; 仓库里不再有导出 `agent-request` 的产品插件（`plugins/remote-agent` 已并入核心并删除），
;; 但 `agent-plugin` world 仍是文档化的第三方扩展点（插件 Host API 说明 §3.1），
;; 因此用一个手写 WAT 组件保住 `call_agent_request` 的正向覆盖：
;;
;; - `agent-request` 的第一个字节是 `p` ⇒ 返回 `ok("{}")`（成功臂）；
;; - 否则 ⇒ 返回 `err(-3)`（失败臂，宿主会把它翻成明确错误）。
;;
;; 组件只 import `log` / `get-time` 两个 Host Function（1.1.0 接口的子集即可实例化）。
(component
  (import "mhop:plugin/host@1.1.0" (instance $host
    (export "log" (func $log (param "level" string) (param "message" string)))
    (export "get-time" (func $get_time (result u64)))
  ))

  (core module $m
    (memory (export "memory") 1)
    (data (i32.const 1024) "{}")

    ;; 线性分配器：宿主会为 method / args-json 各分配一次，固定地址会互相覆盖。
    (global $bump (mut i32) (i32.const 4096))

    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump
        (i32.add (global.get $bump) (i32.add (local.get 3) (i32.const 8))))
      (local.get $ptr))
    (func (export "ping"))
    (func (export "add") (param i32 i32) (result i32)
      i32.const 0)
    (func (export "shutdown"))
    (func (export "on-event") (param i32 i32 i32 i32))

    ;; agent-request: (method, args-json) -> result<string, s32>
    ;; 扁平化后是 3 个值（discriminant + ptr + len）⇒ 超过 MAX_FLAT_RESULTS，
    ;; canonical ABI 要求 **core 函数返回返回区指针**（不是多传一个参数）。
    (func (export "agent-request")
      (param $mptr i32) (param $mlen i32) (param $aptr i32) (param $alen i32)
      (result i32)
      (if (i32.eq (i32.load8_u (local.get $mptr)) (i32.const 112))
        (then
          ;; ok("{}")：discriminant=0，payload=string(ptr=1024, len=2)
          (i32.store (i32.const 2048) (i32.const 0))
          (i32.store offset=4 (i32.const 2048) (i32.const 1024))
          (i32.store offset=8 (i32.const 2048) (i32.const 2)))
        (else
          ;; err(-3)：discriminant=1，payload=s32
          (i32.store (i32.const 2048) (i32.const 1))
          (i32.store offset=4 (i32.const 2048) (i32.const -3))))
      (i32.const 2048))
  )

  (core instance $i (instantiate $m))

  (func (export "ping") (canon lift (core func $i "ping")))
  (func (export "add") (param "a" s32) (param "b" s32) (result s32)
    (canon lift (core func $i "add")))
  (func (export "shutdown") (canon lift (core func $i "shutdown")))
  (func (export "on-event") (param "topic" string) (param "payload" string)
    (canon lift (core func $i "on-event")
      (memory (core memory $i "memory"))
      (realloc (core func $i "realloc"))))
  (func (export "agent-request")
    (param "method" string) (param "args-json" string)
    (result (result string (error s32)))
    (canon lift (core func $i "agent-request")
      (memory (core memory $i "memory"))
      (realloc (core func $i "realloc"))))
)
