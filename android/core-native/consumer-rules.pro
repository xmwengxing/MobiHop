# 保留 NativeCore 类名与 JNI 方法名，避免 R8 裁剪导致 UnsatisfiedLinkError。
-keep class com.mobihop.android.core.NativeCore {
    native <methods>;
}
-keepclasseswithmembernames class * {
    native <methods>;
}
