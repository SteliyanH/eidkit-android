# Consumer ProGuard/R8 rules.
#
# THIS MATTERS MORE THAN USUAL AND IT IS NOT YET FINISHED.
# The card profile is parsed from JSON at run time. Whatever the loader ends up
# reflecting over must be kept here, or profile loading fails IN RELEASE BUILDS
# ONLY — the worst failure mode a library can have, because no debug run
# reproduces it.
#
# The profile loader is not written yet (docs/API-NAMES.md mirror status:
# CardProfileLoader is a stub), so there is nothing to keep. When it lands, the
# rules land with it, and a release-build load test lands with both.
#
# BouncyCastle's provider is loaded by name and its service files must survive.
-keep class org.bouncycastle.jcajce.provider.** { *; }
-keep class org.bouncycastle.jce.provider.** { *; }
-keepattributes *Annotation*
