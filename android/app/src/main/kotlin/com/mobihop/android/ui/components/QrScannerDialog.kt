package com.mobihop.android.ui.components

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

@Composable
fun QrScannerDialog(
    onDismiss: () -> Unit,
    onScanned: (String) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var hasPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var scanHint by remember { mutableStateOf("请将桌面端邀请二维码置于取景框内") }
    // 由相机分析线程写入、主线程读取，必须是线程安全标志而不是 Compose state。
    val handled = remember { AtomicBoolean(false) }
    val disposed = remember { AtomicBoolean(false) }
    val cameraProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasPermission = granted
        if (!granted) {
            scanHint = "未授予相机权限，请授权后重试或改用粘贴链接"
        }
    }

    LaunchedEffect(Unit) {
        if (!hasPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    val executor = remember { Executors.newSingleThreadExecutor() }
    val reader = remember {
        MultiFormatReader().apply {
            setHints(
                mapOf(
                    DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                    DecodeHintType.TRY_HARDER to true,
                ),
            )
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            // 相机绑定在 Activity 生命周期上：弹窗关闭后必须显式解绑，否则相机持续占用。
            runCatching { cameraProviderRef.getAndSet(null)?.unbindAll() }
            executor.shutdown()
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("扫描邀请二维码") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (hasPermission) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(1f),
                    ) {
                        Box(modifier = Modifier.fillMaxSize()) {
                            AndroidView(
                                modifier = Modifier.fillMaxSize(),
                                factory = { ctx ->
                                    val previewView = PreviewView(ctx)
                                    val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                                    cameraProviderFuture.addListener(
                                        {
                                            if (disposed.get()) return@addListener
                                            val provider = runCatching { cameraProviderFuture.get() }.getOrNull()
                                                ?: return@addListener
                                            cameraProviderRef.set(provider)
                                            val preview = Preview.Builder().build().also {
                                                it.surfaceProvider = previewView.surfaceProvider
                                            }
                                            val analysis = ImageAnalysis.Builder()
                                                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                                .build()
                                                .also { imgAnalysis ->
                                                    imgAnalysis.setAnalyzer(executor) { image ->
                                                        try {
                                                            if (!handled.get() && !disposed.get()) {
                                                                val decoded = runCatching {
                                                                    decodeQrFromImage(reader, image)
                                                                }.getOrNull()
                                                                if (decoded != null) {
                                                                    val extracted = extractInviteUri(decoded)
                                                                    if (extracted != null) {
                                                                        if (handled.compareAndSet(false, true)) {
                                                                            ContextCompat.getMainExecutor(ctx).execute {
                                                                                if (!disposed.get()) onScanned(extracted)
                                                                            }
                                                                        }
                                                                    } else {
                                                                        ContextCompat.getMainExecutor(ctx).execute {
                                                                            if (!handled.get() && !disposed.get()) {
                                                                                scanHint = "检测到二维码，但不是有效的 mobihop://join/v1/ 链接"
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        } finally {
                                                            image.close()
                                                        }
                                                    }
                                                }

                                            runCatching {
                                                if (disposed.get()) return@runCatching
                                                provider.unbindAll()
                                                provider.bindToLifecycle(
                                                    lifecycleOwner,
                                                    CameraSelector.DEFAULT_BACK_CAMERA,
                                                    preview,
                                                    analysis,
                                                )
                                            }.onFailure { err ->
                                                ContextCompat.getMainExecutor(ctx).execute {
                                                    if (!disposed.get()) {
                                                        scanHint = "无法打开相机：${err.message ?: "设备不支持"}"
                                                    }
                                                }
                                            }
                                        },
                                        ContextCompat.getMainExecutor(ctx),
                                    )
                                    previewView
                                },
                            )
                        }
                    }
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Button(onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) }) {
                            Text("授予相机权限")
                        }
                    }
                }
                Text(
                    text = scanHint,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("关闭")
            }
        },
    )
}

internal fun extractInviteUri(raw: String): String? {
    val trimmed = raw.trim()
    val idx = trimmed.indexOf("mobihop://join/")
    if (idx < 0) return null
    val slice = trimmed.substring(idx)
    val end = slice.indexOfFirst { it.isWhitespace() }
    val uri = if (end > 0) slice.substring(0, end) else slice
    return uri.takeIf { it.startsWith("mobihop://join/v1/") && it.length > "mobihop://join/v1/".length }
}

private fun decodeQrFromImage(reader: MultiFormatReader, image: ImageProxy): String? {
    val plane = image.planes.firstOrNull() ?: return null
    val width = image.width
    val height = image.height
    if (width <= 0 || height <= 0) return null
    val buffer = plane.buffer
    val data = ByteArray(buffer.remaining())
    buffer.get(data)
    val rowStride = plane.rowStride.coerceAtLeast(width)
    // Y 平面可能带行尾填充，但长度不足一帧说明图像布局异常，直接跳过该帧。
    if ((data.size.toLong()) < rowStride.toLong() * height.toLong()) return null
    val source = runCatching {
        PlanarYUVLuminanceSource(
            data,
            rowStride,
            height,
            0,
            0,
            width,
            height,
            false,
        )
    }.getOrNull() ?: return null
    val normal = try {
        runCatching {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source)))
        }.getOrNull()?.text
    } finally {
        reader.reset()
    }
    if (!normal.isNullOrBlank()) return normal

    val inverted = try {
        runCatching {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source.invert())))
        }.getOrNull()?.text
    } finally {
        reader.reset()
    }
    return inverted?.takeIf { it.isNotBlank() }
}
