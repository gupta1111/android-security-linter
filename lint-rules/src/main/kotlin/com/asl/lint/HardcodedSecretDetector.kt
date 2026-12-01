package com.asl.lint

import com.android.tools.lint.client.api.UElementHandler
import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import org.jetbrains.uast.UElement
import org.jetbrains.uast.UVariable

/** Flags variables or fields with credential-like names that are initialised with a string literal. */
class HardcodedSecretDetector : Detector(), SourceCodeScanner {

    override fun getApplicableUastTypes(): List<Class<out UElement>> = listOf(UVariable::class.java)

    override fun createUastHandler(context: JavaContext): UElementHandler = object : UElementHandler() {
        override fun visitVariable(node: UVariable) {
            val name = node.name ?: return
            if (!SECRET_NAME.containsMatchIn(name)) return
            val value = node.uastInitializer?.evaluate() as? String ?: return
            if (value.length < 8 || looksLikePlaceholder(value)) return

            // The value itself is deliberately NOT included in the message.
            context.report(
                ISSUE, node, context.getLocation(node as UElement),
                "`$name` looks like a hard-coded credential. Keep secrets out of the APK."
            )
        }
    }

    private fun looksLikePlaceholder(value: String): Boolean =
        PLACEHOLDER.containsMatchIn(value) ||
            PLAIN_WORDS.matches(value) ||
            PLAIN_CONSTANT.matches(value) ||
            value.startsWith("http://") || value.startsWith("https://")

    companion object {
        private val SECRET_NAME = Regex(
            "(api_?key|secret|passw(or)?d|pwd|private_?key|(auth|access|api|refresh|bearer|session|jwt)_?token)",
            RegexOption.IGNORE_CASE
        )
        private val PLACEHOLDER = Regex(
            "your[_-]|example|placeholder|x{4,}|\\*{3,}|<[^>]+>|changeme|dummy|todo|\\$\\{",
            RegexOption.IGNORE_CASE
        )
        private val PLAIN_WORDS = Regex("[a-z]+([_.\\-][a-z]+)*")
        private val PLAIN_CONSTANT = Regex("[A-Z]+(_[A-Z]+)*")

        val ISSUE: Issue = Issue.create(
            id = "AslHardcodedSecret",
            briefDescription = "Hard-coded credential",
            explanation = """
                Secrets stored in source code ship in every APK and are trivial to extract.
                Fetch short-lived tokens from your backend, or protect local secrets with the Android Keystore.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(HardcodedSecretDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
