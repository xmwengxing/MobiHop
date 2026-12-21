// MobiHop Android 根构建脚本。
//
// 版本组合按本机已验证的缓存钉死（AGP 8.5.2 + Gradle 8.9 + Kotlin 2.0.20 +
// JDK 17 + compileSdk 34 + NDK 27）；升级时先确认三件套匹配再改。
plugins {
    id("com.android.application") version "8.5.2" apply false
    id("com.android.library") version "8.5.2" apply false
    id("org.jetbrains.kotlin.android") version "2.0.20" apply false
    id("org.jetbrains.kotlin.jvm") version "2.0.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.20" apply false
    id("org.jetbrains.kotlin.plugin.serialization") version "2.0.20" apply false
}
