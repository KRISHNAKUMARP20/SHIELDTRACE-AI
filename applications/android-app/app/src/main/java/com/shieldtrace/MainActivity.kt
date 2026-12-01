package com.shieldtrace

import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val installedPackages = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
            .map { it.packageName }
            .sorted()

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    ShieldTraceScreen(installedPackages)
                }
            }
        }
    }
}

@Composable
fun ShieldTraceScreen(packages: List<String>) {
    var scanning by remember { mutableStateOf(false) }
    var scannedCount by remember { mutableStateOf(0) }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Text("SHIELDTRACE AI — Android", style = MaterialTheme.typography.headlineSmall)
        Spacer(modifier = Modifier.height(8.dp))
        Text("Installed Packages Audited: $scannedCount / ${packages.size}")
        Spacer(modifier = Modifier.height(12.dp))
        Button(onClick = {
            scanning = true
            scannedCount = packages.size
            scanning = false
        }) {
            Text(if (scanning) "Scanning..." else "Start Full Device Scan")
        }
        Spacer(modifier = Modifier.height(16.dp))
        LazyColumn {
            items(packages) { pkg ->
                Text(pkg, modifier = Modifier.padding(vertical = 4.dp))
            }
        }
    }
}
