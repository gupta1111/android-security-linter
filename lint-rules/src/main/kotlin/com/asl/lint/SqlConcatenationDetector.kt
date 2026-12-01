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
import org.jetbrains.uast.UPolyadicExpression

/**
 * Flags SQLiteDatabase.rawQuery / execSQL whose SQL argument is built inline with
 * `+` concatenation or a Kotlin string template.
 *
 * Limitation: a query assembled in a separate variable is not tracked.
 */
class SqlConcatenationDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf("rawQuery", "execSQL")

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        if (!context.evaluator.isMemberInClass(method, "android.database.sqlite.SQLiteDatabase")) return
        val sql = node.valueArguments.firstOrNull() ?: return

        // "a" + b  and  "a $b"  are both UPolyadicExpressions that contain a non-literal operand.
        if (sql is UPolyadicExpression && sql.operands.any { it.evaluate() == null }) {
            context.report(
                ISSUE, node, context.getLocation(sql),
                "SQL is built by concatenating values into the query string. Use bind arguments (`?`) instead."
            )
        }
    }

    companion object {
        val ISSUE: Issue = Issue.create(
            id = "AslSqlConcatenation",
            briefDescription = "Possible SQL injection",
            explanation = """
                Concatenating or interpolating values into a SQL string lets input change the query.
                Pass user data as bind arguments: `db.rawQuery("... WHERE name = ?", arrayOf(name))`.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(SqlConcatenationDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
