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

/** Flags Cipher.getInstance("DES"), "RC4", "AES" (= ECB), "AES/ECB/..." and friends. */
class InsecureCipherDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf("getInstance")

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        if (!context.evaluator.isMemberInClass(method, "javax.crypto.Cipher")) return
        val algorithm = node.valueArguments.firstOrNull()?.evaluate() as? String ?: return
        val upper = algorithm.uppercase()

        val weakAlgorithm = WEAK_ALGORITHMS.any { upper == it || upper.startsWith("$it/") }
        val ecbMode = upper == "AES" || upper.contains("/ECB/")

        if (weakAlgorithm || ecbMode) {
            val reason = if (weakAlgorithm) "a broken or deprecated algorithm" else "ECB mode"
            context.report(
                ISSUE, node, context.getLocation(node),
                "`$algorithm` uses $reason. Use `AES/GCM/NoPadding` with a random IV."
            )
        }
    }

    companion object {
        private val WEAK_ALGORITHMS =
            listOf("DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARCFOUR", "BLOWFISH")

        val ISSUE: Issue = Issue.create(
            id = "AslInsecureCipher",
            briefDescription = "Insecure cipher algorithm or mode",
            explanation = """
                DES, 3DES, RC2, RC4 and Blowfish are broken or deprecated, and `Cipher.getInstance("AES")`
                silently defaults to ECB mode, which leaks patterns in the plaintext.
                Use `AES/GCM/NoPadding` with a fresh random IV for every message.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(InsecureCipherDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
