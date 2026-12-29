package com.cyberguardian.ai

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.speech.tts.TextToSpeech
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import androidx.lifecycle.lifecycleScope
import com.cyberguardian.ai.api.CyberGuardianApi
import com.cyberguardian.ai.ml.OfflineOnDeviceDetector
import com.cyberguardian.ai.ui.CyberGuardianAppUI
import kotlinx.coroutines.launch
import java.util.Locale

class MainActivity : ComponentActivity(), TextToSpeech.OnInitListener {
    private val api = CyberGuardianApi()
    private lateinit var offlineDetector: OfflineOnDeviceDetector
    private var tts: TextToSpeech? = null
    private val sharedTextState = mutableStateOf("")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        offlineDetector = OfflineOnDeviceDetector(this)
        tts = TextToSpeech(this, this)
        handleShareIntent(intent)

        setContent {
            var offlineMode by remember { mutableStateOf(false) }
            var simpleMode by remember { mutableStateOf(false) }
            var resultTitle by remember { mutableStateOf("") }
            var resultDetails by remember { mutableStateOf("") }
            var payCheckResult by remember { mutableStateOf("") }

            fun analyze(rawText: String) {
                if (rawText.isBlank()) return
                if (offlineMode) {
                    val res = offlineDetector.predict(rawText)
                    resultTitle = "${res.riskLevel} Risk (${res.riskScore}/100) [Offline]"
                    resultDetails = res.explanation + if (res.screenShareOrApkWarning) "\nWARNING: Screen-share or APK risk detected!" else ""
                } else {
                    lifecycleScope.launch {
                        try {
                            val isUrl = rawText.trim().startsWith("http://") || rawText.trim().startsWith("https://")
                            val json = api.shareCheck(
                                text = if (!isUrl) rawText else null,
                                url = if (isUrl) rawText.trim() else null
                            )
                            val block = json.optJSONObject("text_analysis") ?: json.optJSONObject("url_analysis")
                            if (block != null) {
                                resultTitle = "${block.optString("risk_level")} Risk (${block.optInt("risk_score")}/100)"
                                resultDetails = block.optString("explanation")
                            }
                        } catch (_: Exception) {
                            val fallback = offlineDetector.predict(rawText)
                            resultTitle = "${fallback.riskLevel} Risk (${fallback.riskScore}/100) [Offline Fallback]"
                            resultDetails = fallback.explanation
                        }
                    }
                }
            }

            LaunchedEffect(sharedTextState.value) {
                if (sharedTextState.value.isNotBlank()) {
                    analyze(sharedTextState.value)
                }
            }

            CyberGuardianAppUI(
                initialSharedText = sharedTextState.value,
                offlineMode = offlineMode,
                simpleMode = simpleMode,
                onToggleOffline = { offlineMode = it },
                onToggleSimple = { simpleMode = it },
                onAnalyzeText = { analyze(it) },
                onReadAloud = { text -> tts?.speak(text, TextToSpeech.QUEUE_FLUSH, null, "cg_read") },
                resultTitle = resultTitle,
                resultDetails = resultDetails,
                onCheckBeforePay = { upi, phone, qrRecv, threat, screenShare ->
                    lifecycleScope.launch {
                        try {
                            val res = api.checkBeforeYouPay(upi, phone, qrRecv, threat, screenShare)
                            payCheckResult = "${res.optString("verdict")} (${res.optInt("risk_score")}/100)\n${res.optJSONArray("warnings")?.join("\n") ?: ""}"
                        } catch (e: Exception) {
                            payCheckResult = "Network unavailable — never scan a QR or enter UPI PIN to receive money."
                        }
                    }
                },
                payCheckResult = payCheckResult
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleShareIntent(intent)
    }

    private fun handleShareIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        if (intent.type == "text/plain") {
            sharedTextState.value = intent.getStringExtra(Intent.EXTRA_TEXT) ?: ""
        } else if (intent.type?.startsWith("image/") == true) {
            @Suppress("DEPRECATION")
            val imageUri: Uri? = intent.getParcelableExtra(Intent.EXTRA_STREAM)
            if (imageUri != null) {
                lifecycleScope.launch {
                    try {
                        val bytes = contentResolver.openInputStream(imageUri)?.readBytes() ?: return@launch
                        val res = api.uploadImageForOcr(bytes, "shared_screenshot.png")
                        sharedTextState.value = res.optJSONObject("ocr")?.optString("extracted_text") ?: ""
                    } catch (_: Exception) {
                    }
                }
            }
        }
    }

    override fun onInit(status: Int) {
        if (status == TextToSpeech.SUCCESS) {
            tts?.language = Locale("en", "IN")
        }
    }

    override fun onDestroy() {
        tts?.shutdown()
        super.onDestroy()
    }
}
