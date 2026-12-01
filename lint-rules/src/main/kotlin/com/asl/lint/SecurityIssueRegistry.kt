package com.asl.lint

import com.android.tools.lint.client.api.IssueRegistry
import com.android.tools.lint.client.api.Vendor
import com.android.tools.lint.detector.api.CURRENT_API
import com.android.tools.lint.detector.api.Issue

class SecurityIssueRegistry : IssueRegistry() {

    override val issues: List<Issue> = listOf(
        InsecureCipherDetector.ISSUE,
        WeakHashDetector.ISSUE,
        WebViewSecurityDetector.ISSUE_JAVASCRIPT,
        WebViewSecurityDetector.ISSUE_FILE_ACCESS,
        SslErrorBypassDetector.ISSUE,
        SqlConcatenationDetector.ISSUE,
        HardcodedSecretDetector.ISSUE,
        ExportedProviderDetector.ISSUE,
    )

    override val api: Int = CURRENT_API

    override val minApi: Int = 8

    override val vendor: Vendor = Vendor(
        vendorName = "Android Security Linter",
        identifier = "com.asl:lint-rules",
        feedbackUrl = "https://github.com/YOUR_USERNAME/android-security-linter/issues",
    )
}
