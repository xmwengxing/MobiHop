# 原生核心的 JNI 符号通过 Java_ 命名约定导出，R8 不会裁剪；保留 native 方法名及 JNI 回调模型即可。
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class com.mobihop.android.core.** { *; }

# kotlinx.serialization 生成的 $serializer 与 Companion
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
-keep,includedescriptorclasses class com.mobihop.android.api.**$$serializer { *; }
-keepclassmembers class com.mobihop.android.api.** { *** Companion; }
-keep class com.mobihop.android.api.** { *; }

# CameraX / ZXing
-keep class androidx.camera.** { *; }
-keep class com.google.zxing.** { *; }

# OkHttp / Okio
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
