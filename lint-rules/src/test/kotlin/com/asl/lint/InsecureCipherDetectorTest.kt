package com.asl.lint

import com.android.tools.lint.checks.infrastructure.LintDetectorTest
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Issue

/** Uses only JDK classes, so it needs no Android SDK. */
class InsecureCipherDetectorTest : LintDetectorTest() {

    override fun getDetector(): Detector = InsecureCipherDetector()

    override fun getIssues(): List<Issue> = listOf(InsecureCipherDetector.ISSUE)

    fun testDesIsFlagged() {
        lint().files(
            java(
                """
                package test.pkg;
                import javax.crypto.Cipher;
                class Test {
                    void f() throws Exception { Cipher.getInstance("DES/CBC/PKCS5Padding"); }
                }
                """
            ).indented()
        ).run().expectErrorCount(1)
    }

    fun testBareAesIsFlaggedBecauseItMeansEcb() {
        lint().files(
            java(
                """
                package test.pkg;
                import javax.crypto.Cipher;
                class Test {
                    void f() throws Exception { Cipher.getInstance("AES"); }
                }
                """
            ).indented()
        ).run().expectErrorCount(1)
    }

    fun testAesGcmIsClean() {
        lint().files(
            java(
                """
                package test.pkg;
                import javax.crypto.Cipher;
                class Test {
                    void f() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); }
                }
                """
            ).indented()
        ).run().expectClean()
    }
}
