(component
  (import "mhop:plugin/host@1.0.0" (instance $host
    (export "log" (func $log (param "level" string) (param "message" string)))
    (export "get-time" (func $get_time (result u64)))
    (export "register-udp-hook" (func $register (param "port" u16) (result s32)))
    (export "update-node-meta" (func $update (param "key" string) (param "value" string) (result s32)))
    (export "subscribe-event" (func $subscribe (param "topic" string) (result s32)))
    (export "unsubscribe-event" (func $unsubscribe (param "topic" string) (result s32)))
  ))

  (core module $m
    (import "host" "register-udp-hook" (func $register (param i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 4096)
    (func (export "ping"))
    (func (export "add") (param i32 i32) (result i32)
      i32.const 25565
      call $register)
    (func (export "shutdown"))
    (func (export "on-event") (param i32 i32 i32 i32))
  )

  (alias export $host "register-udp-hook" (func $register-host))
  (core func $register-lower (canon lower (func $register-host)))

  (core instance $host_impl
    (export "register-udp-hook" (func $register-lower)))
  (core instance $i (instantiate $m
    (with "host" (instance $host_impl))))

  (func (export "ping") (canon lift (core func $i "ping")))
  (func (export "add") (param "a" s32) (param "b" s32) (result s32)
    (canon lift (core func $i "add")))
  (func (export "shutdown") (canon lift (core func $i "shutdown")))
  (func (export "on-event") (param "topic" string) (param "payload" string)
    (canon lift (core func $i "on-event") (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
)
