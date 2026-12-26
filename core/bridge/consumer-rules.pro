# JNA reflection & direct-mapping targets
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-dontwarn com.sun.jna.**
-dontwarn java.awt.**

# UniFFI generated FFI bindings, callbacks, and structures
-keep class uniffi.** { *; }
-keepclassmembers class uniffi.** { *; }
