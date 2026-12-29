package com.cyberguardian.ai.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun CyberGuardianAppUI(
    initialSharedText: String,
    offlineMode: Boolean,
    simpleMode: Boolean,
    onToggleOffline: (Boolean) -> Unit,
    onToggleSimple: (Boolean) -> Unit,
    onAnalyzeText: (String) -> Unit,
    onReadAloud: (String) -> Unit,
    resultTitle: String,
    resultDetails: String,
    onCheckBeforePay: (String, String, Boolean, Boolean, Boolean) -> Unit,
    payCheckResult: String
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var textInput by remember(initialSharedText) { mutableStateOf(initialSharedText) }
    val context = LocalContext.current
    val bodyFontSize = if (simpleMode) 20.sp else 15.sp

    Scaffold(
        topBar = {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                Text("CyberGuardian AI", fontSize = if (simpleMode) 26.sp else 21.sp, fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = simpleMode, onClick = { onToggleSimple(!simpleMode) }, label = { Text("Simple Mode") })
                    FilterChip(selected = offlineMode, onClick = { onToggleOffline(!offlineMode) }, label = { Text("Offline Model") })
                    Button(
                        onClick = { selectedTab = 2 },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626))
                    ) { Text("I Have Been Scammed") }
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .padding(innerPadding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState())
        ) {
            TabRow(selectedTabIndex = selectedTab) {
                Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Scan") })
                Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Pay Check") })
                Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("Emergency") })
            }
            Spacer(Modifier.height(14.dp))

            when (selectedTab) {
                0 -> {
                    Text("Paste or Share Message / Link (AF-01)", fontSize = bodyFontSize, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = textInput,
                        onValueChange = { textInput = it },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp),
                        placeholder = { Text("Shared or pasted text / URL...") }
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { onAnalyzeText(textInput) }) { Text("Analyze") }
                        if (resultDetails.isNotBlank()) {
                            OutlinedButton(onClick = { onReadAloud("$resultTitle. $resultDetails") }) { Text("Read Aloud") }
                        }
                    }
                    if (resultTitle.isNotBlank()) {
                        Spacer(Modifier.height(12.dp))
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Text(resultTitle, fontWeight = FontWeight.Bold, fontSize = bodyFontSize)
                                Spacer(Modifier.height(4.dp))
                                Text(resultDetails, fontSize = bodyFontSize)
                            }
                        }
                    }
                }

                1 -> {
                    var upi by remember { mutableStateOf("") }
                    var phone by remember { mutableStateOf("") }
                    var qrRecv by remember { mutableStateOf(false) }
                    var threat by remember { mutableStateOf(false) }
                    var screenShare by remember { mutableStateOf(false) }

                    Text("Check Before You Pay (AF-03)", fontSize = bodyFontSize, fontWeight = FontWeight.Bold)
                    OutlinedTextField(value = upi, onValueChange = { upi = it }, label = { Text("Payee UPI ID") }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = phone, onValueChange = { phone = it }, label = { Text("Phone Number") }, modifier = Modifier.fillMaxWidth())
                    Row { Checkbox(checked = qrRecv, onCheckedChange = { qrRecv = it }); Text("Scanning QR / PIN to RECEIVE money?", fontSize = bodyFontSize) }
                    Row { Checkbox(checked = threat, onCheckedChange = { threat = it }); Text("Account block or arrest threat?", fontSize = bodyFontSize) }
                    Row { Checkbox(checked = screenShare, onCheckedChange = { screenShare = it }); Text("AnyDesk / TeamViewer running?", fontSize = bodyFontSize) }
                    Button(onClick = { onCheckBeforePay(upi, phone, qrRecv, threat, screenShare) }) { Text("Verify Payment Safety") }
                    if (payCheckResult.isNotBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Card { Text(payCheckResult, modifier = Modifier.padding(12.dp), fontSize = bodyFontSize) }
                    }
                }

                2 -> {
                    Text("Emergency Fraud & Crisis Support (AF-04)", fontSize = bodyFontSize, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(8.dp))
                    EmergencyDialButton(context, "Call 1930 — Cyber Fraud Helpline", "1930")
                    EmergencyDialButton(context, "Call 112 — National Emergency", "112")
                    EmergencyDialButton(context, "Call 14416 — Tele-MANAS Mental Health", "14416")
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(onClick = {
                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://cybercrime.gov.in/")))
                    }, modifier = Modifier.fillMaxWidth()) {
                        Text("Open National Cyber Crime Portal (cybercrime.gov.in)")
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "1. Call 1930 immediately with UTR number.\n2. Contact your bank to freeze UPI/cards (app cannot freeze transactions without bank authorization).\n3. Preserve all screenshots & chats.",
                        fontSize = bodyFontSize
                    )
                }
            }
        }
    }
}

@Composable
private fun EmergencyDialButton(context: Context, label: String, number: String) {
    Button(
        onClick = { context.startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:$number"))) },
        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFB91C1C)),
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)
    ) {
        Text(label, fontWeight = FontWeight.Bold)
    }
}
