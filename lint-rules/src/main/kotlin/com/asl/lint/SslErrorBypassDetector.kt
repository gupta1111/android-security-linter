package com.asl.lint

import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import com.intellij.psi.PsiMethod
import org.jetbrains.uast.UCallExpression

/** Flags SslErrorHandler.proceed(), the classic "ignore SSL errors" WebView bug. */
class SslErrorBypassDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf("proceed")

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        if (context.evaluator.isMemberInClass(method, "android.webkit.SslErrorHandler")) {
            context.report(
                ISSUE, node, context.getLocation(node),
                "Calling `proceed()` ignores the SSL error and accepts an invalid certificate. Call `cancel()` instead."
            )
        }
    }

    companion object {
        val ISSUE: Issue = Issue.create(
            id = "AslSslErrorBypass",
            briefDescription = "SSL errors ignored in WebView",
            explanation = """
                `SslErrorHandler.proceed()` continues loading a page whose certificate is invalid,
                which defeats TLS and allows man-in-the-middle attacks. Cancel the request instead.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(SslErrorBypassDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
