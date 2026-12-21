(component
  (import "mhop:plugin/host@1.0.0" (instance $host
    (export "log" (func $log (param "level" string) (param "message" string)))
    (export "get-time" (func $get_time (result u64)))
    (export "register-udp-hook" (func $register (param "port" u16) (result s32)))
    (export "update-node-meta" (func $update (param "key" string) (param "value" string) (result s32)))
    (export "subscribe-event" (func $subscribe (param "topic" string) (result s32)))
    (export "unsubscribe-event" (func $unsubscribe (param "topic" string) (result s32)))
  ))

  (core module $mem
    (memory (export "memory") 1))

  (core module $m
    (import "env" "memory" (memory $mem 1))
    (import "host" "log" (func $log (param i32 i32 i32 i32)))
    (global $next (mut i32) (i32.const 1024))
    (export "memory" (memory $mem))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      global.get $next
      local.set $p
      global.get $next
      local.get 3
      i32.add
      global.set $next
      local.get $p)
    (func (export "ping"))
    (func (export "add") (param i32 i32) (result i32)
      i32.const 0)
    (func (export "shutdown"))
    (func (export "on-event") (param i32 i32 i32 i32)
      local.get 0
      local.get 1
      local.get 2
      local.get 3
      call $log))

  (core instance $mem_i (instantiate $mem))
  (alias export $host "log" (func $log-host))
  (core func $log-lower
    (canon lower (func $log-host) (memory (core memory $mem_i "memory"))))
  (core instance $host_impl
    (export "log" (func $log-lower)))
  (core instance $i (instantiate $m
    (with "env" (instance $mem_i))
    (with "host" (instance $host_impl))))

  (func (export "ping") (canon lift (core func $i "ping")))
  (func (export "add") (param "a" s32) (param "b" s32) (result s32)
    (canon lift (core func $i "add")))
  (func (export "shutdown") (canon lift (core func $i "shutdown")))
  (func (export "on-event") (param "topic" string) (param "payload" string)
    (canon lift (core func $i "on-event") (memory (core memory $i "memory")) (realloc (core func $i "realloc")))))
