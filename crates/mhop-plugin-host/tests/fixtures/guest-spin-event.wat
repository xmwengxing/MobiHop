(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 4096)
    (func (export "ping")
      (loop $loop (br $loop)))
    (func (export "add") (param i32 i32) (result i32)
      local.get 0
      local.get 1
      i32.add)
    (func (export "shutdown"))
    (func (export "on-event") (param i32 i32 i32 i32)
      (loop $loop (br $loop)))
  )
  (core instance $i (instantiate $m))
  (func (export "ping") (canon lift (core func $i "ping")))
  (func (export "add") (param "a" s32) (param "b" s32) (result s32)
    (canon lift (core func $i "add")))
  (func (export "shutdown") (canon lift (core func $i "shutdown")))
  (func (export "on-event") (param "topic" string) (param "payload" string)
    (canon lift (core func $i "on-event") (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
)
