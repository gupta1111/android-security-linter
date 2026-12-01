package com.asl.lint

import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.XmlContext
import com.android.tools.lint.detector.api.XmlScanner
import org.w3c.dom.Element

/** Manifest check: an exported <provider> with no permission is readable by every app. */
class ExportedProviderDetector : Detector(), XmlScanner {

    override fun getApplicableElements(): Collection<String> = listOf("provider")

    override fun visitElement(context: XmlContext, element: Element) {
        fun attr(name: String): String = element.getAttributeNS(ANDROID_URI, name)

        if (attr("exported") != "true") return
        val hasPermission = attr("permission").isNotEmpty() ||
            attr("readPermission").isNotEmpty() ||
            attr("writePermission").isNotEmpty()
        if (hasPermission) return

        context.report(
            ISSUE, element, context.getNameLocation(element),
            "Exported content provider without a permission: any app can query it. " +
                "Set `android:exported=\"false\"` or protect it with `android:permission`."
        )
    }

    companion object {
        private const val ANDROID_URI = "http://schemas.android.com/apk/res/android"

        val ISSUE: Issue = Issue.create(
            id = "AslExportedProvider",
            briefDescription = "Exported content provider without permission",
            explanation = """
                An exported `<provider>` with no `android:permission` can be queried and modified by any
                installed app, which is a common source of data leaks and SQL injection.
            """.trimIndent(),
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(ExportedProviderDetector::class.java, Scope.MANIFEST_SCOPE),
        )
    }
}
