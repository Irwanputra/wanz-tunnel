plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "id.wanz.tunnel"
    compileSdk = 34
    defaultConfig {
        applicationId = "id.wanz.tunnel"
        minSdk = 29
        targetSdk = 34
        versionCode = 34
        versionName = "2.9.20"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("debug") // APK langsung bisa dipasang; ganti dengan keystore sendiri untuk rilis
        }
    }
    buildFeatures { buildConfig = true }
    // Dua varian ketebalan:
    // - full : semua fitur, termasuk SlowDNS (pustaka native gomobile ~9 MB)
    // - lite : tanpa pustaka native SlowDNS → APK ~2 MB; SlowDNS otomatis
    //   nonaktif saat dijalankan (guard nativeAvailable() menampilkan
    //   pesan jelas), fitur SSH/VPN/payload/WS tetap lengkap.
    flavorDimensions += "engine"
    productFlavors {
        create("full") { dimension = "engine" }
        create("lite") {
            dimension = "engine"
            versionNameSuffix = "-lite"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

// Varian lite tidak mengemas libgojni.so (pustaka native SlowDNS yang paling
// besar). Penjaga nativeAvailable() di SlowDns.kt memastikan aplikasi tetap
// berjalan normal tanpa pustaka itu.
androidComponents {
    onVariants { v ->
        if (v.flavorName == "lite") {
            v.packaging.jniLibs.excludes.add("**/libgojni.so")
        }
    }
}

dependencies {
    implementation("com.github.mwiede:jsch:0.2.21") // pustaka SSH
    implementation(files("libs/hev-socks5-tunnel.aar")) // tun2socks untuk mode VPN
    implementation(files("libs/slowdns.aar")) // terowongan SlowDNS (dnstt) via gomobile
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303") // org.json asli untuk uji JSON profil
}
