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
    (import "host" "subscribe-event" (func $subscribe (param i32 i32) (result i32)))
    (import "host" "unsubscribe-event" (func $unsubscribe (param i32 i32) (result i32)))
    (export "memory" (memory $mem))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 4096)
    (data (i32.const 0) "peer.up")
    (func (export "ping")
      i32.const 0
      i32.const 7
      call $unsubscribe
      drop)
    (func (export "add") (param i32 i32) (result i32)
      i32.const 0
      i32.const 7
      call $subscribe)
    (func (export "shutdown"))
    (func (export "on-event") (param i32 i32 i32 i32))
  )

  (core instance $mem_i (instantiate $mem))
  (alias export $host "subscribe-event" (func $subscribe-host))
  (alias export $host "unsubscribe-event" (func $unsubscribe-host))
  (core func $subscribe-lower
    (canon lower (func $subscribe-host) (memory (core memory $mem_i "memory"))))
  (core func $unsubscribe-lower
    (canon lower (func $unsubscribe-host) (memory (core memory $mem_i "memory"))))
  (core instance $host_impl
    (export "subscribe-event" (func $subscribe-lower))
    (export "unsubscribe-event" (func $unsubscribe-lower)))
  (core instance $i (instantiate $m
    (with "env" (instance $mem_i))
    (with "host" (instance $host_impl))))

  (func (export "ping") (canon lift (core func $i "ping")))
  (func (export "add") (param "a" s32) (param "b" s32) (result s32)
    (canon lift (core func $i "add")))
  (func (export "shutdown") (canon lift (core func $i "shutdown")))
  (func (export "on-event") (param "topic" string) (param "payload" string)
    (canon lift (core func $i "on-event") (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
)
