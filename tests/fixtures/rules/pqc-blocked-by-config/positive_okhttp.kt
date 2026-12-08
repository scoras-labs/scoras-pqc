import okhttp3.ConnectionSpec
import okhttp3.TlsVersion

val spec: ConnectionSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
    .tlsVersions(TlsVersion.TLS_1_2)
    .build()
