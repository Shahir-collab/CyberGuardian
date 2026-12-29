package com.cyberguardian.ai.api

import com.cyberguardian.ai.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class CyberGuardianApi(private val baseUrl: String = BuildConfig.API_BASE_URL) {
    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .build()

    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    suspend fun shareCheck(text: String?, url: String?, qrPayload: String? = null): JSONObject = withContext(Dispatchers.IO) {
        val bodyJson = JSONObject().apply {
            if (!text.isNullOrBlank()) put("text", text)
            if (!url.isNullOrBlank()) put("url", url)
            if (!qrPayload.isNullOrBlank()) put("qr_payload", qrPayload)
            put("source_app", "android_share_menu")
        }
        val req = Request.Builder()
            .url("$baseUrl/share-check")
            .post(bodyJson.toString().toRequestBody(jsonMedia))
            .build()
        client.newCall(req).execute().use { resp ->
            JSONObject(resp.body?.string() ?: "{}")
        }
    }

    suspend fun uploadImageForOcr(imageBytes: ByteArray, filename: String): JSONObject = withContext(Dispatchers.IO) {
        val body = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart("file", filename, imageBytes.toRequestBody("image/png".toMediaType()))
            .addFormDataPart("auto_analyze", "true")
            .build()
        val req = Request.Builder()
            .url("$baseUrl/analyze/ocr")
            .post(body)
            .build()
        client.newCall(req).execute().use { resp ->
            JSONObject(resp.body?.string() ?: "{}")
        }
    }

    suspend fun checkBeforeYouPay(upi: String, phone: String, receivingViaQr: Boolean, urgentThreat: Boolean, screenShare: Boolean): JSONObject =
        withContext(Dispatchers.IO) {
            val bodyJson = JSONObject().apply {
                if (upi.isNotBlank()) put("payee_upi", upi)
                if (phone.isNotBlank()) put("payee_phone", phone)
                put("receiving_money_via_qr_or_pin", receivingViaQr)
                put("urgent_block_or_arrest_threat", urgentThreat)
                put("screen_sharing_active", screenShare)
            }
            val req = Request.Builder()
                .url("$baseUrl/payments/check-before-you-pay")
                .post(bodyJson.toString().toRequestBody(jsonMedia))
                .build()
            client.newCall(req).execute().use { resp ->
                JSONObject(resp.body?.string() ?: "{}")
            }
        }
}
