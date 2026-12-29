package com.cyberguardian.ai.ml

import android.content.Context
import org.json.JSONObject
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

data class OfflineScanResult(
    val isScam: Boolean,
    val riskLevel: String,
    val riskScore: Int,
    val explanation: String,
    val screenShareOrApkWarning: Boolean
)

/**
 * AF-10: On-device TF-IDF + LogisticRegression detector for private offline checks.
 */
class OfflineOnDeviceDetector(context: Context) {
    private val vocabulary = HashMap<String, Int>()
    private val idf: DoubleArray
    private val weights: DoubleArray
    private val intercept: Double
    private val threshold: Double

    init {
        val rawJson = context.assets.open("on_device_model.json").bufferedReader().use { it.readText() }
        val obj = JSONObject(rawJson)
        val vocabObj = obj.getJSONObject("vocabulary")
        val keys = vocabObj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            vocabulary[k] = vocabObj.getInt(k)
        }
        val idfArr = obj.getJSONArray("idf")
        idf = DoubleArray(idfArr.length()) { i -> idfArr.getDouble(i) }
        val wArr = obj.getJSONArray("weights")
        weights = DoubleArray(wArr.length()) { i -> wArr.getDouble(i) }
        intercept = obj.getDouble("intercept")
        threshold = obj.optDouble("threshold", 0.52)
    }

    fun predict(text: String): OfflineScanResult {
        val cleaned = text.lowercase().replace(Regex("[^\\p{L}\\p{N}\\s]"), " ").trim()
        val tokens = if (cleaned.isEmpty()) emptyList() else cleaned.split(Regex("\\s+"))
        val tf = HashMap<String, Int>()
        for (i in tokens.indices) {
            tf[tokens[i]] = (tf[tokens[i]] ?: 0) + 1
            if (i + 1 < tokens.size) {
                val bg = "${tokens[i]} ${tokens[i + 1]}"
                tf[bg] = (tf[bg] ?: 0) + 1
            }
        }

        val vec = ArrayList<Pair<Int, Double>>()
        var normSq = 0.0
        for ((term, cnt) in tf) {
            val idx = vocabulary[term] ?: continue
            val value = (1.0 + ln(cnt.toDouble())) * idf[idx]
            vec.add(idx to value)
            normSq += value * value
        }
        val norm = if (normSq > 0.0) sqrt(normSq) else 1.0
        var logit = intercept
        for ((idx, value) in vec) {
            logit += (value / norm) * weights[idx]
        }
        val prob = 1.0 / (1.0 + exp(-logit.coerceIn(-30.0, 30.0)))
        val score = (prob * 100.0).toInt()
        val isScam = prob >= threshold
        val riskLevel = when {
            score >= 80 -> "Critical"
            score >= 55 -> "High"
            score >= 30 -> "Medium"
            else -> "Low"
        }
        val apkOrScreenShare = Regex("(anydesk|teamviewer|quicksupport|rustdesk|\\.apk)", RegexOption.IGNORE_CASE).containsMatchIn(text)
        return OfflineScanResult(
            isScam = isScam,
            riskLevel = riskLevel,
            riskScore = score,
            explanation = "Evaluated locally on-device without sending data over the network (score: $score%).",
            screenShareOrApkWarning = apkOrScreenShare
        )
    }
}
