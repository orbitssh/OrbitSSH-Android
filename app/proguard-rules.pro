# JNA & UniFFI (also provided via :core:bridge consumer-rules.pro)
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-dontwarn com.sun.jna.**
-dontwarn java.awt.**

-keep class uniffi.** { *; }
-keepclassmembers class uniffi.** { *; }

# Termux terminal emulator & renderer
-keep class com.termux.terminal.** { *; }
-keep class com.termux.view.** { *; }
