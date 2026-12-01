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

/**
 * Flags risky WebView configuration calls:
 *  - setJavaScriptEnabled(true), addJavascriptInterface(...)
 *  - setAllowFileAccessFromFileURLs(true), setAllowUniversalAccessFromFileURLs(true)
 *
 * Limitation: this visits method calls. Kotlin property syntax
 * (`settings.javaScriptEnabled = true`) is not a call in UAST, so the Python
 * scanner and the Semgrep rules cover that form. Adding it here is a good extension.
 */
class WebViewSecurityDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf(
        "setJavaScriptEnabled",
        "addJavascriptInterface",
        "setAllowFileAccessFromFileURLs",
        "setAllowUniversalAccessFromFileURLs",
    )

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        val evaluator = context.evaluator
        when (method.name) {
            "setJavaScriptEnabled" -> {
                if (evaluator.isMemberInClass(method, "android.webkit.WebSettings") && firstArgIsTrue(node)) {
                    context.report(
                        ISSUE_JAVASCRIPT, node, context.getLocation(node),
                        "JavaScript is enabled in a WebView. Enable it only for trusted https content."
                    )
                }
            }
            "addJavascriptInterface" -> {
                if (evaluator.isMemberInClass(method, "android.webkit.WebView")) {
                    context.report(
                        ISSUE_JAVASCRIPT, node, context.getLocation(node),
                        "`addJavascriptInterface` exposes native methods to every page in this WebView."
                    )
                }
            }
            else -> {
                if (evaluator.isMemberInClass(method, "android.webkit.WebSettings") && firstArgIsTrue(node)) {
                    context.report(
                        ISSUE_FILE_ACCESS, node, context.getLocation(node),
                        "`${method.name}(true)` lets local pages read arbitrary files and origins."
                    )
                }
            }
        }
    }

    private fun firstArgIsTrue(node: UCallExpression): Boolean =
        node.valueArguments.firstOrNull()?.evaluate() as? Boolean == true

    companion object {
        val ISSUE_JAVASCRIPT: Issue = Issue.create(
            id = "AslWebViewJavaScript",
            briefDescription = "JavaScript or JavaScript bridge enabled in WebView",
            explanation = """
                Enabling JavaScript (or exposing a JavaScript interface) makes XSS in loaded content a
                path into the app. Only enable it for trusted https origins and keep the bridge minimal.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 6,
            severity = Severity.WARNING,
            implementation = Implementation(WebViewSecurityDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )

        val ISSUE_FILE_ACCESS: Issue = Issue.create(
            id = "AslWebViewFileAccess",
            briefDescription = "WebView can read files through file URLs",
            explanation = """
                `setAllowFileAccessFromFileURLs` and `setAllowUniversalAccessFromFileURLs` let a local page
                read arbitrary files and other origins. Leave them false and serve local content with
                `WebViewAssetLoader`.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(WebViewSecurityDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
