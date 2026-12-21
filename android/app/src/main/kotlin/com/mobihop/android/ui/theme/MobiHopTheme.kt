package com.mobihop.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F62FE),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD8E5FF),
    onPrimaryContainer = Color(0xFF001B47),
    secondary = Color(0xFF0E7490),
    onSecondary = Color.White,
    surface = Color(0xFFF6F8FC),
    background = Color(0xFFF6F8FC),
    surfaceVariant = Color(0xFFE7ECF5),
    onSurface = Color(0xFF101828),
    onSurfaceVariant = Color(0xFF475467),
    error = Color(0xFFD92D20),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF6EA8FF),
    onPrimary = Color(0xFF002D6B),
    primaryContainer = Color(0xFF153B73),
    onPrimaryContainer = Color(0xFFD8E5FF),
    secondary = Color(0xFF38BDF8),
    onSecondary = Color(0xFF003546),
    surface = Color(0xFF0F172A),
    background = Color(0xFF0B1220),
    surfaceVariant = Color(0xFF1E293B),
    onSurface = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF94A3B8),
    error = Color(0xFFF97066),
)

@Composable
fun MobiHopTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
