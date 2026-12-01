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

/** Flags MessageDigest.getInstance("MD5" / "SHA-1"). */
class WeakHashDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf("getInstance")

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        if (!context.evaluator.isMemberInClass(method, "java.security.MessageDigest")) return
        val algorithm = node.valueArguments.firstOrNull()?.evaluate() as? String ?: return
        if (algorithm.uppercase() in WEAK_HASHES) {
            context.report(
                ISSUE, node, context.getLocation(node),
                "`$algorithm` is collision-prone. Use SHA-256 or better, or a password KDF for passwords."
            )
        }
    }

    companion object {
        private val WEAK_HASHES = setOf("MD2", "MD4", "MD5", "SHA-1", "SHA1")

        val ISSUE: Issue = Issue.create(
            id = "AslWeakHash",
            briefDescription = "Weak hash function",
            explanation = """
                MD5 and SHA-1 are vulnerable to collisions and must not be used for integrity checks,
                signatures or password storage. Use SHA-256 or stronger, and PBKDF2/scrypt/Argon2 for passwords.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 6,
            severity = Severity.WARNING,
            implementation = Implementation(WeakHashDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
