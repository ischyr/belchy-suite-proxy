// Auto-generated from prompt.txt — faithful reference content for the Guide page.
export const TESTCASES = [
{
"group": "Authentication & Session Issues",
"rows": [
{
"name": "Broken Authentication",
"issues": "Login bypass via SQLi, default creds (admin/admin), weak password policy, no lockout, predictable flow"
},
{
"name": "Weak Password Policy",
"issues": "Short passwords allowed, no complexity, reused passwords accepted, no history check, common passwords allowed"
},
{
"name": "Credential Stuffing",
"issues": "No rate limit, reused passwords work, no CAPTCHA, no IP blocking, no MFA"
},
{
"name": "Brute Force",
"issues": "Unlimited attempts, no delay, no lockout, weak detection, no alerts"
},
{
"name": "Session Fixation",
"issues": "Session ID not regenerated, attacker sets session, reused session after login, no validation"
},
{
"name": "Session Hijacking",
"issues": "Cookies stolen via XSS, no Secure flag, session reuse, no IP/device binding, predictable tokens"
},
{
"name": "Missing Session Timeout",
"issues": "Sessions valid for long time, no idle timeout, persistent login, no forced logout"
},
{
"name": "Broken Logout",
"issues": "Session still active after logout, token not invalidated, back button access works, multiple sessions active"
},
{
"name": "Concurrent Login",
"issues": "Login mutiple browser or device at the same time"
},
{
"name": "Cookie Issues",
"issues": "Missing HttpOnly, no Secure flag, no SameSite, cookies accessible via JS, weak scope"
},
{
"name": "Session Prediction",
"issues": "Sequential session IDs, guessable tokens, weak randomness, predictable patterns"
},
{
"name": "Two-Factor Bypass",
"issues": "2FA optional, bypass via API, token reuse, no enforcement, backup codes weak"
},
{
"name": "Password Reset Flaws",
"issues": "Predictable tokens, no expiry, reusable links, user enumeration, no verification"
}
]
},
{
"group": "Access Control Issues",
"rows": [
{
"name": "IDOR",
"issues": "Change ID in URL, access other users’ data, edit profiles, download чуж files, API ID tampering"
},
{
"name": "Missing Authorization",
"issues": "API works without auth, direct URL access, frontend-only checks, no backend validation"
},
{
"name": "Improper Access Control",
"issues": "Weak role checks, bypass restrictions, hidden endpoints exposed, inconsistent rules"
},
{
"name": "Privilege Escalation",
"issues": "User becomes admin, role param modified, accessing restricted APIs, bypassing checks"
},
{
"name": "Vertical Escalation",
"issues": "Normal user → admin panel, admin APIs exposed, role upgrade possible"
},
{
"name": "Horizontal Escalation",
"issues": "Access other users’ data, modify accounts, read private info"
},
{
"name": "Forced Browsing",
"issues": "Access hidden endpoints, guessing URLs, bypass navigation flow"
},
{
"name": "Mass Assignment",
"issues": "Extra fields accepted, role=admin injected, hidden fields trusted"
},
{
"name": "Parameter Tampering",
"issues": "Modify price, quantity, role, IDs, discount values"
},
{
"name": "Business Logic Flaw",
"issues": "Skip steps, bypass payment, multiple coupon use, workflow abuse"
},
{
"name": "Price Manipulation",
"issues": "Change price client-side, intercept requests, negative values, free purchase"
},
{
"name": "Missing Function Level Access",
"issues": "Restricted functions exposed via API, no role checks"
}
]
},
{
"group": "Injection Vulnerabilities",
"rows": [
{
"name": "SQL Injection",
"issues": "' OR 1=1, data dump, login bypass, union queries, error-based extraction"
},
{
"name": "Blind SQL Injection",
"issues": "Time-based delays, boolean-based, no visible output"
},
{
"name": "NoSQL Injection",
"issues": "JSON injection, bypass auth, query manipulation"
},
{
"name": "Command Injection",
"issues": "; ls, && whoami, execute OS commands, chain commands"
},
{
"name": "Code Injection",
"issues": "Execute arbitrary code, eval misuse, dynamic execution"
},
{
"name": "LDAP Injection",
"issues": "Manipulate LDAP queries, bypass login, extract directory data"
},
{
"name": "XPath Injection",
"issues": "Modify XML queries, bypass auth, extract data"
},
{
"name": "SSTI",
"issues": "{{7*7}}, access server objects, read configs, RCE"
},
{
"name": "XXE",
"issues": "Read /etc/passwd, SSRF, file disclosure, DoS"
},
{
"name": "CRLF Injection",
"issues": "Header injection, response splitting, cookie manipulation"
},
{
"name": "HTTP Parameter Pollution",
"issues": "Duplicate params override values, bypass filters"
},
{
"name": "Template Injection",
"issues": "Unsafe rendering of user input, server-side execution"
},
{
"name": "Expression Language Injection",
"issues": "Inject EL expressions, access server data"
},
{
"name": "ORM Injection",
"issues": "Manipulate ORM queries, bypass logic"
}
]
},
{
"group": "Client-Side Issues",
"rows": [
{
"name": "XSS",
"issues": "<script> injection, cookie theft, session hijack, defacement"
},
{
"name": "Stored XSS",
"issues": "Persistent scripts, affects all users, stored in DB"
},
{
"name": "DOM XSS",
"issues": "JS handles input unsafely, URL fragment injection"
},
{
"name": "Clickjacking",
"issues": "No X-Frame-Options, hidden iframe attacks"
},
{
"name": "Tabnabbing",
"issues": "Replace original tab, phishing page"
},
{
"name": "Reverse Tabnabbing",
"issues": "Missing noopener, opener access"
},
{
"name": "DOM Clobbering",
"issues": "Overwriting DOM elements, JS manipulation"
},
{
"name": "Prototype Pollution",
"issues": "Modify JS objects globally"
},
{
"name": "Client-Side Validation Only",
"issues": "No server validation, bypass via request"
},
{
"name": "Sensitive Data in JS",
"issues": "Tokens/keys exposed in frontend"
}
]
},
{
"group": "File Handling Issues",
"rows": [
{
"name": "File Upload",
"issues": "Upload web shells, no validation, MIME bypass"
},
{
"name": "Unrestricted Upload",
"issues": "Execute uploaded files, no restrictions"
},
{
"name": "File Upload Bypass",
"issues": "Double extensions, null byte bypass"
},
{
"name": "LFI",
"issues": "Include local files, read configs"
},
{
"name": "RFI",
"issues": "Remote file execution"
},
{
"name": "Path Traversal",
"issues": "../ access system files"
},
{
"name": "File Download Issues",
"issues": "Download arbitrary files"
},
{
"name": "Directory Listing",
"issues": "File structure exposed"
},
{
"name": "Backup Files",
"issues": ".bak, .old, accessible"
},
{
"name": "Log File Exposure",
"issues": "Logs readable, sensitive data inside"
}
]
},
{
"group": "API & Web Services",
"rows": [
{
"name": "Unsecured API",
"issues": "No auth, open endpoints"
},
{
"name": "Excessive Data Exposure",
"issues": "Returns unnecessary data"
},
{
"name": "Lack of Rate Limiting",
"issues": "Abuse APIs easily"
},
{
"name": "SSRF",
"issues": "Access internal services"
},
{
"name": "CORS Misconfiguration",
"issues": "* origin, credentials allowed"
},
{
"name": "GraphQL Misconfig",
"issues": "Introspection enabled"
},
{
"name": "WebSocket Issues",
"issues": "No authentication"
},
{
"name": "API Versioning Issues",
"issues": "Old insecure APIs accessible"
},
{
"name": "Improper Input Validation",
"issues": "No validation on API"
},
{
"name": "Insecure Serialization",
"issues": "Unsafe data handling"
}
]
},
{
"group": "Security Misconfiguration",
"rows": [
{
"name": "Missing Security Headers",
"issues": "No CSP, HSTS, Permission Policy X-Framer Options, X-Conten-Type Options etc."
},
{
"name": "CSP Misconfiguration",
"issues": "Too permissive"
},
{
"name": "Debug Mode Enabled",
"issues": "Internal data leak"
},
{
"name": "Verbose Errors",
"issues": "Stack traces"
},
{
"name": "Default Credentials",
"issues": "Admin/admin works"
},
{
"name": "Content Type confuction",
"issues": "Force browser to load and executed content type"
},
{
"name": "Directory Listing Enabled",
"issues": "File browsing"
},
{
"name": "CDN Misconfiguration",
"issues": "Sensitive data cached"
},
{
"name": "Third-party Script Risk",
"issues": "External JS compromise"
},
{
"name": "Web Cache Deception",
"issues": "Cached sensitive data by frontent"
},
{
"name": "Third-party Script Risk",
"issues": "External JS compromise"
},
{
"name": "Trace Method Enable",
"issues": "Check if Trace Method is enabled"
}
]
},
{
"group": "Data Exposure & Storage",
"rows": [
{
"name": "Information Disclosure",
"issues": "Sensitive data leak"
},
{
"name": "Sensitive Files Exposure",
"issues": ".env, configs"
},
{
"name": "Hardcoded Secrets",
"issues": "API keys in code"
},
{
"name": "Insecure Storage",
"issues": "Plaintext passwords"
},
{
"name": "Weak Hashing",
"issues": "MD5/SHA1 used"
},
{
"name": "Mixed Content",
"issues": "HTTP in HTTPS"
},
{
"name": "Referrer Leak",
"issues": "Sensitive data in headers"
},
{
"name": "Browser Storage Issues",
"issues": "Tokens in localStorage"
}
]
},
{
"group": "Advanced & Logic Issues",
"rows": [
{
"name": "Race Condition",
"issues": "Double spending"
},
{
"name": "JWT Issues",
"issues": "Weak secret, no validation"
},
{
"name": "OAuth Misconfig",
"issues": "Token leakage"
},
{
"name": "SSO Issues",
"issues": "Weak trust model"
},
{
"name": "CAPTCHA Bypass",
"issues": "Automation possible"
},
{
"name": "Workflow Bypass",
"issues": "Skip steps"
},
{
"name": "Replay Attack",
"issues": "Reuse requests"
},
{
"name": "State Management Issues",
"issues": "Inconsistent app state"
}
]
},
{
"group": "Network & Transport",
"rows": [
{
"name": "Missing HTTPS",
"issues": "HTTP used"
},
{
"name": "Weak TLS",
"issues": "Weak ciphers"
},
{
"name": "Outdated TLS",
"issues": "Deprecated versions"
},
{
"name": "Host Header Injection",
"issues": "Reset poisoning"
},
{
"name": "Subdomain Takeover",
"issues": "Dangling DNS"
},
{
"name": "Web Cache Issues",
"issues": "Cache poisoning"
}
]
}
];
export const MINDEX = [
"Web API Pentesting",
"HTTP 401/403 Authorization Bypasses",
"Special HTTP Headers",
"Sensitive Information Exfiltration from a Web Page",
"Referer Header and Referrer Policy Leakage",
"Burp Suite: Intruder and Session Testing",
"Reflecting Techniques - PoCs and Polygloths CheatSheet",
"2FA/MFA/OTP Bypass",
"Account Takeover",
"Application-Layer DoS (Unrestricted Resource Consumption)",
"Browser Extension Pentesting Methodology",
"Bypass Payment Process",
"Business Logic Vulnerabilities",
"Captcha Bypass",
"Cache Poisoning and Cache Deception",
"Clickjacking",
"Client Side Template Injection (CSTI)",
"Client Side Path Traversal",
"Command Injection",
"Apache Commons Text String Interpolation Injection",
"Content Security Policy (CSP) Bypass",
"Content Spoofing (Text and HTML Injection)",
"Cookies Hacking",
"CORS - Misconfigurations & Bypass",
"CRLF (%0D%0A) Injection",
"CSRF (Cross Site Request Forgery)",
"Dangling Markup - HTML scriptless injection",
"DApps - Decentralized Applications",
"Dependency Confusion",
"Deserialization",
"Domain/Subdomain takeover",
"Email Injections",
"File Inclusion/Path traversal",
"File Upload",
"Formula/CSV/Doc/LaTeX/GhostScript Injection",
"gRPC-Web Pentest",
"HTTP Connection Contamination",
"HTTP Connection Request Smuggling",
"HTTP Request Smuggling / HTTP Desync Attack",
"HTTP/2 Protocol-Level DoS (CONTINUATION Flood, MadeYouReset)",
"HTTP Response Smuggling / Desync",
"Upgrade Header Smuggling",
"hop-by-hop headers",
"IDOR",
"JWT Vulnerabilities (Json Web Tokens)",
"JSON, XML and YAML Hacking",
"LDAP Injection",
"Login Bypass",
"Mass Assignment Cwe 915",
"NoSQL injection",
"OAuth to Account takeover",
"Open Redirect",
"ORM Injection",
"Parameter Pollution | JSON Injection",
"Phone-Number URI Parameter Injection and OTP Normalization",
"PostMessage Vulnerabilities",
"Proxy / WAF Protections Bypass",
"Race Condition",
"Rate Limit Bypass",
"Reflected File Download (RFD)",
"Registration & Takeover Vulnerabilities",
"Regular expression Denial of Service - ReDoS",
"Reset/Forgotten Password Bypass",
"Reverse Tab Nabbing",
"RSQL Injection",
"SAML Attacks",
"Server Side Inclusion/Edge Side Inclusion Injection",
"Server-Side JavaScript Injection (Node.js eval, Function, vm)",
"Soap Jax Ws Threadlocal Auth Bypass",
"SQL Injection",
"SSRF (Server Side Request Forgery)",
"SSTI (Server Side Template Injection)",
"Timing Attacks",
"Unicode Injection",
"UUID Insecurities",
"Webhook Security (Inbound Webhook Forgery)",
"WebSocket Attacks",
"Web Tool - WFuzz",
"XPATH injection",
"XSLT Server Side Injection (Extensible Stylesheet Language Transformations)",
"XXE - XEE - XML External Entity",
"XML Injection (Tag Injection)",
"XSS (Cross Site Scripting)",
"XSSI (Cross-Site Script Inclusion)",
"XS-Search/XS-Leaks",
"Iframe Traps"
];
export const METHODOLOGY = [
{
"section": "Preparation",
"items": [
"Obtain proper permissions and approvals for the test.",
"Define the scope of the test.",
"Gather initial information about the target."
]
},
{
"section": "Reconnaissance",
"items": [
"Passive information gathering (e.g., using search engines, WHOIS lookup).",
"Active information gathering (e.g., subdomain enumeration, banner grabbing)."
]
},
{
"section": "Scanning",
"items": [
"Detect live hosts using tools like Nmap, Nuclei, Cloudsploit.",
"Service detection and version enumeration."
]
},
{
"section": "Vulnerability Assessment",
"items": [
"Identify vulnerabilities using automated tools."
]
},
{
"section": "Exploitation",
"items": [
"Try to exploit identified vulnerabilities without knowing the internals."
]
},
{
"section": "Static Analysis",
"items": [
"Review source code for vulnerabilities.",
"Analyze configurations and defaults."
]
},
{
"section": "Dynamic Analysis",
"items": [
"Test the application's runtime behavior."
]
},
{
"section": "Software & Architecture Review",
"items": [
"Check if the software is patched to the latest versions.",
"Inspect architectural design for security best practices."
]
},
{
"section": "Specific Web Vulnerabilities",
"items": [
"Test for OWASP Top 10 vulnerabilities:",
"SQL Injection",
"Cross-Site Scripting (XSS)",
"Cross-Site Request Forgery (CSRF)",
"Security misconfigurations",
"Broken authentication and session management",
"… and others.",
"Check for misconfigurations in web server settings.",
"Identify insecure direct object references."
]
},
{
"section": "Post Exploitation",
"items": [
"Gather valuable data (if within the scope).",
"Understand the depth of access.",
"Test for lateral movement within the network."
]
},
{
"section": "Reporting",
"items": [
"Document all findings.",
"Prioritize vulnerabilities based on risk.",
"Provide remediation recommendations.",
"Offer a re-test, if necessary."
]
},
{
"section": "Cleanup",
"items": [
"Ensure that all changes made to the system are reverted.",
"Remove any tools or payloads used during the test."
]
},
{
"section": "Table of Contents",
"items": [
"Information Gathering",
"Network Tests",
"Secure Transmission",
"Preparation",
"Registration",
"Authentication",
"Authorization",
"Denial of Service",
"Session Management",
"Profile Details",
"Password Recovery",
"Data Validation",
"Error Handling",
"Application Logic",
"Hosting",
"CAPTCHA",
"Headers",
"Risky Functionality - File Uploads",
"Risky Functionality - Card Payment",
"HTML 5",
"Cryptography",
"Business Logic"
]
},
{
"section": "Information Gathering",
"items": [
"Identify web server & technologies",
"Manually explore the site",
"Spider/crawl for missed or hidden content",
"Subdomains Enumeration",
"Directory enumeration",
"Find leaked ids, emails (pwndb)",
"Identify WAF",
"Crawl all the site for interesting keywords like password, token, etc",
"Test for debug parameters",
"Identify data entry points",
"Try to locate /robots.txt /crossdomain.xml /clientaccesspolicy.xml /phpinfo.php /sitemap.xml /.DS_Store",
"Review comments on source code",
"Check /.git",
"Shodan",
"Google dorking",
"Check waybackurls (gau and waybackurls)",
"Identify user roles",
"Perform Web Application Fingerprinting",
"Identify multiple versions/channels",
"Identify all hostnames and ports",
"Identify technologies used",
"Identify client-side code",
"Identify third-party hosted content"
]
},
{
"section": "Network Tests",
"items": [
"Check ICMP packets allowed",
"Check DMARC policies (spoofcheck)",
"Look services on other ports than 80 and 443",
"Check UDP ports (udp-proto-scanner or nmap)",
"Test SSL (testssl)"
]
},
{
"section": "Secure Transmission",
"items": [
"Check SSL Version, Algorithms, Key length",
"Check for Digital Certificate Validity (Duration, Signature and CN)",
"Check credentials only delivered over HTTPS",
"Check that the login form is delivered over HTTPS",
"Check session tokens only delivered over HTTPS",
"Check if HTTP Strict Transport Security (HSTS) in use"
]
},
{
"section": "Preparation",
"items": [
"Study site structure",
"Make a list with all possible test cases"
]
},
{
"section": "Registration",
"items": [
"Duplicate registration",
"Overwrite existing user (existing user takeover)",
"Username uniqueness",
"Weak password policy",
"Insufficient email verification process",
"Weak registration implementation or allows disposable email addresses",
"Fuzz after user creation to check if any folder have been overwritten or created with your profile name",
"Add only spaces in password"
]
},
{
"section": "Authentication",
"items": [
"Username enumeration",
"Resilience to password guessing",
"Account recovery function",
"\"Remember me\" function",
"Impersonation function",
"Autocomplete function on input forms",
"Unsafe distribution of credentials",
"Fail-open conditions",
"Multi-stage mechanisms",
"SQL Injections",
"Lack of password confirmation on change email, password or 2FA",
"Weak login function over HTTP and HTTPS if both are available",
"Check for password wordlist (cewl and burp-goldenNuggets)",
"Test 0auth login functionality for Open Redirection",
"Test response tampering in SAML authentication",
"In OTP check guessable codes and race conditions",
"If JWT, check common flaws",
"Browser cache weakness (eg Pragma, Expires, Max-age)"
]
},
{
"section": "Authorization",
"items": [
"Test for path traversal",
"Test for bypassing authorization schema",
"Test for vertical Access control problems (a.k.a. Privilege Escalation)",
"Test for horizontal Access control problems (between two users at the same privilege level)",
"Test for missing authorization"
]
},
{
"section": "Denial of Service",
"items": [
"Test for anti-automation",
"Test for account lockout",
"Test for HTTP protocol DoS",
"Test for SQL wildcard DoS",
"Test for NoSQL wildcard DoS",
"Test for Batching Attack SQL/NoSQL",
"Test for Validation Limit Fetch/GET/POST/Query"
]
},
{
"section": "Session",
"items": [
"Session handling",
"Test tokens for meaning",
"Test tokens for predictability",
"Insecure transmission of tokens",
"Disclosure of tokens in logs",
"Mapping of tokens to sessions",
"Session termination",
"Session fixation",
"Cross-site request forgery",
"Cookie scope",
"Decode Cookie (Base64, hex, URL etc.)",
"Cookie expiration time",
"Check HTTPOnly and Secure flags",
"Use same cookie from a different effective IP address or system",
"Access controls",
"Effectiveness of controls using multiple accounts",
"Check for concurrent login through different machine/IP",
"Bypass AntiCSRF tokens"
]
},
{
"section": "Profile/Account details",
"items": [
"Find parameter with user id and try to tamper in order to get the details of other users",
"Create a list of features that are pertaining to a user account only and try CSRF",
"Change email id and update with any existing email id. Check if its getting validated on server or not.",
"Check any new email confirmation link and what if user doesn't confirm.",
"File upload: Unsafe File upload, No Antivirus, No Size Limit, File extension, Filter Bypass, burp",
"CSV import/export: Command Injection, XSS, macro injection",
"Check profile picture URL and find email id/user info or EXIF Geolocation Data",
"Imagetragick in picture profile upload",
"Metadata of all downloadable files",
"Account deletion option and try to reactivate with \"Forgot password\" feature",
"Try bruteforce enumeration when change any user unique parameter.",
"Check application request re-authentication for sensitive operations"
]
},
{
"section": "Forgot password",
"items": [
"Invalidate session on Logout and Password reset",
"Uniqueness of ffffforget password reset link/code",
"Reset links expiration time",
"Find user id or other sensitive fields in reset link and tamper them",
"Request 2 reset passwords links and use the older",
"Check if many requests have sequential tokens"
]
},
{
"section": "Data Validation",
"items": [
"Fuzz all request parameters",
"Identify all reflected data",
"Reflected XSS",
"HTTP header injection in GET & POST (X Forwarded Host)",
"Arbitrary redirection",
"Stored attacks",
"OS command injection",
"Path traversal",
"SMTP injection",
"Native software flaws (buffer overflow, integer bugs, format strings)",
"SOAP injection",
"LDAP injection",
"XPath injection",
"XXE in any request, change content-type to text/xml",
"Stored XSS",
"SQL injection",
"NoSQL injection",
"HTTP Request Smuggling",
"Open redirect",
"SSRF in previously discovered open ports",
"xmlrpc.php DOS",
"Test for Cross Site Flashing",
"Test for Code Injection",
"Test for Expression Language Injection",
"Test for Overflow (Stack, Heap and Integer)",
"Test for Format String",
"Test for incubated vulnerabilities",
"Test for HTTP Verb Tampering",
"Test for Remote File Inclusion",
"Compare client-side and server-side validation rules",
"Test for HTTP parameter pollution",
"Test for Mass Assignment",
"Test for NULL/Invalid Session Cookie"
]
},
{
"section": "Error handling",
"items": [
"Access custom pages like /whatever_fake.php (.aspx,.html,.etc)",
"Add multiple parameters in GET and POST request using different values",
"Add \"[]\", \"]]\", and \"[[\" in cookie values and parameter values to create errors",
"Generate error by giving input as \"/~randomthing/%s\" at the end of URL",
"Use Burp Intruder \"Fuzzing Full\" List in input to generate error codes",
"Try different HTTP Verbs like PATCH, DEBUG or wrong like FAKE"
]
},
{
"section": "Application Logic",
"items": [
"Identify the logic attack surface",
"Test transmission of data via the client",
"Test for reliance on client-side input validation",
"Thick-client components (Java, ActiveX, Flash)",
"Multi-stage processes for logic flaws",
"Handling of incomplete input",
"Trust boundaries",
"Transaction logic",
"Implemented CAPTCHA in email forms to avoid flooding",
"Tamper product id, price or quantity value in any action (add, modify, delete, place, pay…)",
"Tamper gift or discount codes",
"Reuse gift codes",
"Try stored XSS in non-limited fields like address",
"Check in payment form if CVV and card number is in clear text or masked",
"Check if is processed by the app itself or sent to 3rd parts",
"IDOR from other users details ticket/cart/shipment",
"Check PRINT or PDF creation for IDOR",
"Check unsubscribe button with user enumeration",
"Parameter pollution on social media sharing links",
"CORS (corsy)",
"Change POST sensitive requests to GET"
]
},
{
"section": "Basic Mobile Security",
"items": [
"salt from payment gateways should not be hardcoded.",
"secret / auth token from 3rd party SDK's should not be hardcoded.",
"API calls intended to be done server to server should not be done from the app.",
"In Android, all the granted permissions should be carefully evaluated.",
"On iOS, store sensitive information (authentication tokens, API keys, etc.) in the system keychain. Do not store this kind of information in the user defaults.",
"Certificate pinning is highly recommended."
]
},
{
"section": "Data Storage",
"items": [
"The Keystore is used to store sensitive data, such as user credentials or cryptographic keys.",
"No sensitive data is written to application logs.",
"No sensitive data is shared with third parties unless it is a necessary part of the architecture.",
"The keyboard cache is disabled on text inputs that process sensitive data.",
"No sensitive data is exposed via IPC mechanisms.",
"No sensitive data, such as passwords or pins, is exposed through the user interface.",
"No sensitive data is included in backups.",
"Sensitive data is removed from views when they're moved to the background."
]
},
{
"section": "Platform Interaction",
"items": [
"The app only requests the minimum set of permissions necessary.",
"All inputs from external sources and the user are validated and if necessary sanitized. This includes data received via the UI, IPC mechanisms such as intents, custom URLs, and network sources.",
"The app does not export sensitive functionality via custom URL schemes without proper protection.",
"The app does not export sensitive functionality through IPC facilities without proper protection.",
"JavaScript is disabled in WebViews unless explicitly required.",
"WebViews are configured to allow only the minimum set of protocol handlers required (ideally, only https is supported). Potentially dangerous handlers, such as file, tel and app-id, are disabled.",
"If native methods of the app are exposed to a WebView, that WebView only renders JavaScript contained within the app package.",
"Object serialization, if any, is implemented using safe serialization APIs."
]
},
{
"section": "Cryptography",
"items": [
"The app does not rely on symmetric cryptography with hardcoded keys as a sole method of encryption.",
"The app uses proven implementations of cryptographic primitives.",
"The app uses cryptographic primitives that are appropriate for the particular use-case, configured with parameters that adhere to industry best practices.",
"The app does not use cryptographic protocols or algorithms that are widely considered depreciated for security purposes.",
"All random values are generated using a sufficiently secure random number generator.",
"The app doesn't re-use the same cryptographic key for multiple purposes.",
"Check for weak algorithms usage"
]
},
{
"section": "Authentication",
"items": [
"If the app provides users with access to a remote service, an acceptable form of authentication such as username/password authentication is performed at the remote endpoint.",
"A password policy exists and is enforced at the remote endpoint.",
"The remote endpoint implements an exponential back-off, or temporarily locks the user account, when incorrect authentication credentials are submitted an excessive number of times.",
"If stateful session management is used, the remote endpoint uses randomly generated session identifiers to authenticate client requests without sending the user's credentials.",
"If stateless token-based authentication is used, the server provides a token signed using a secure algorithm.",
"The remote endpoint terminates the existing stateful session or invalidates the stateless session token when the user logs out.",
"Biometric authentication, if any, is not event-bound (i.e. using an API that simply returns \"true\" or \"false\"). Instead, it is based on unlocking the Keystore."
]
},
{
"section": "WebViews",
"items": [
"WebViews correctly validate incoming URLs.",
"The app sanitizes the JavaScript data when injected.",
"WebViewClient sanitizes the Intent received from the URL before launching it."
]
},
{
"section": "Network",
"items": [
"Data is encrypted on the network using TLS. The secure channel is used consistently throughout the app.",
"The TLS settings are in line with current best practices, or as close as possible if the mobile operating system does not support the recommended standards.",
"The app verifies the X.509 certificate of the remote endpoint when the secure channel is established. Only certificates signed by a trusted CA are accepted."
]
},
{
"section": "Code Quality",
"items": [
"The app is signed and provisioned with valid certificate.",
"The app has been built in release mode, with settings appropriate for a release build (e.g. non-debuggable).",
"Debugging symbols have been removed from native binaries.",
"Debugging code has been removed, and the app does not log verbose errors or debugging messages.",
"Third-party libraries have been checked for weaknesses",
"The app catches and handles possible exceptions.",
"Error handling logic in security controls denies access by default.",
"In unmanaged code, memory is allocated, freed and used securely.",
"Free security features offered by the toolchain, such as byte-code minification, stack protection, PIE support and automatic reference counting, are activated."
]
},
{
"section": "Defense-in-Depth",
"items": [
"A second factor of authentication exists at the remote endpoint and the 2FA requirement is consistently enforced.",
"Sessions and access tokens are invalidated at the remote endpoint after a predefined period of inactivity.",
"The app does not hold sensitive data in memory longer than necessary, and memory is cleared explicitly after use.",
"The app enforces a minimum device-access-security policy, such as requiring the user to set a device passcode.",
"Step-up authentication is required to enable actions that deal with sensitive data or transactions.",
"The app either uses its own certificate store, or pins the endpoint certificate or public key, and subsequently does not establish connections with endpoints that offer a different certificate or key, even if signed by a trusted CA.",
"The app doesn't rely on a single insecure communication channel (email or SMS) for critical operations, such as enrollments and account recovery.",
"The app detects whether it is being executed on a rooted device. Depending on the business requirement, users are warned, or the app is terminated if the device is rooted.",
"The app informs the user of all login activities with his or her account. Users are able view a list of devices used to access the account, and to block specific devices.",
"The app educates the user about the types of personally identifiable information."
]
},
{
"section": "CI & CD",
"items": [
"Audit your design and implementation with unit/integration tests coverage.",
"Use a code review process and disregard self-approval.",
"Ensure that all components of your services are statically scanned by AV software before pushing to production, including vendor libraries and other dependencies.",
"Design a rollback solution for deployments."
]
},
{
"section": "Infrastructure",
"items": [
"Ensure you can do upgrades without downtime. Ensure you can quickly update software in a fully automated manner.",
"Create all infrastructure using a tool such as Terraform, and not via the cloud console. Infrastructure should be defined as “code” and be able to be recreated at the push of a button. Have zero tolerance for any resource created in the cloud by hand — Terraform can then audit your configuration.",
"Use centralized logging for all services. You should never need SSH to access or retrieve logs.",
"Don’t SSH into services except for one-off diagnosis. Using SSH regularly, typically means you have not automated an important task.",
"Don’t keep port 22 open on any AWS service groups on a permanent basis. Instead consider allowing only authorized IPs to SSH on the box.",
"Create immutable hosts instead of long-lived servers that you patch and upgrade. (See Immutable Infrastructure Can Be More Secure).",
"Use an Intrusion Detection System like SenseDeep or service to minimize APTs."
]
},
{
"section": "Hosting",
"items": [
"Segregation in shared infrastructures",
"Segregation between ASP-hosted applications",
"Web server vulnerabilities",
"Dangerous HTTP methods",
"Proxy functionality",
"Virtual hosting misconfiguration",
"Check for internal numeric IP's in request",
"Check for external numeric IP's and resolve it",
"References to cloud assets"
]
},
{
"section": "CAPTCHA",
"items": [
"Send old captcha value.",
"Send old captcha value with old session ID.",
"Request captcha absolute path like www.url.com/captcha/1.png",
"Remove captcha with any adblocker and request again",
"Bypass with OCR tool",
"Test CAPTCHA expiration time and session management."
]
},
{
"section": "Headers",
"items": [
"X-XSS-Protection - mitigated if cloud service (WAF)",
"Strict-Transport-Security - mitigated if cloud service (WAF)",
"Content-Security-Policy - mitigated if cloud service (WAF)",
"Public-Key-Pins",
"X-Frame-Options",
"X-Content-Type-Options - mitigated if cloud service (WAF)",
"Referer-Policy",
"Cache-Control - mitigated if cloud service and be set",
"Expires - mitigated if cloud service"
]
},
{
"section": "Risky Functionality - File Uploads",
"items": [
"Test that acceptable file types are whitelisted",
"Test that file size limits, upload frequency and total file counts are defined and are enforced",
"Test that file contents match the defined file type",
"Test that all file uploads have Anti-Virus scanning in-place.",
"Test that unsafe filenames are sanitised",
"Test that uploaded files are not directly accessible within the web root",
"Test that uploaded files are not served on the same hostname/port",
"Test that files and other media are integrated with the authentication and authorisation schemas"
]
},
{
"section": "Risky Functionality - Card Payment",
"items": [
"Test for known vulnerabilities and configuration issues on Web Server and Web Application",
"Test for default or guessable password",
"Test for non-production data in live environment, and vice-versa",
"Test for Injection vulnerabilities",
"Test for Buffer Overflows",
"Test for Insecure Cryptographic Storage",
"Test for Insufficient Transport Layer Protection",
"Test for Improper Error Handling",
"Test for all vulnerabilities with a CVSS v2 score > 4.0",
"Test for Authentication and Authorization issues",
"Test for CSRF/JWT",
"Test for race conditions"
]
},
{
"section": "HTML 5",
"items": [
"Test Web Messaging",
"Check Offline Web Application"
]
},
{
"section": "Business Logic",
"items": [
"Test for feature misuse",
"Test for lack of non-repudiation",
"Test for trust relationships",
"Test for integrity of data",
"Test segregation of duties"
]
}
];
export const GLOSSARY = [
{
"term": "Advanced Encryption Standard (AES)",
"def": "The most widely used symmetric encryption algorithm, providing secure encryption in 128, 192, or 256-bit key variants."
},
{
"term": "API Key Exposure",
"def": "When API keys or credentials are inadvertently revealed in public locations like code repositories, client-side code, or logs, enabling u..."
},
{
"term": "Arbitrary File Read",
"def": "A vulnerability that allows attackers to read files from the server's filesystem they shouldn't access, exposing configurations, credenti..."
},
{
"term": "Arbitrary File Write",
"def": "A critical vulnerability allowing attackers to write files to arbitrary locations on the server, typically leading to code execution via ..."
},
{
"term": "Argon2",
"def": "The current recommended password hashing algorithm, winner of the Password Hashing Competition, with configurable memory, time, and paral..."
},
{
"term": "Banner Grabbing",
"def": "A reconnaissance technique collecting service identification strings that reveal software names, versions, and configuration details."
},
{
"term": "bcrypt",
"def": "A password hashing function with built-in salt and configurable work factor, designed to be slow enough to resist brute-force attacks."
},
{
"term": "Billion Laughs Attack",
"def": "A denial-of-service attack using nested XML entity definitions that exponentially expand into gigabytes of data, exhausting server memory."
},
{
"term": "Blind SQL Injection",
"def": "A SQL injection technique where query results are not directly visible, requiring attackers to infer data by analyzing application behavi..."
},
{
"term": "Blind SSRF",
"def": "An SSRF variant where the attacker cannot see the response content, requiring out-of-band techniques or timing analysis to confirm and ex..."
},
{
"term": "Blind XXE",
"def": "An XXE variant where parsed data isn't reflected in responses, requiring out-of-band techniques like DNS or HTTP callbacks to exfiltrate ..."
},
{
"term": "Boolean-Based Blind SQL Injection",
"def": "A blind SQL injection technique where data is extracted by observing different application responses based on whether injected conditions..."
},
{
"term": "Broken Access Control",
"def": "A category of vulnerabilities where restrictions on authenticated users are not properly enforced, allowing access to unauthorized functi..."
},
{
"term": "Broken Object Level Authorization (BOLA)",
"def": "An API vulnerability where the application fails to verify user permissions before granting access to objects, allowing unauthorized data..."
},
{
"term": "Burp Suite",
"def": "The industry-standard web security testing platform with proxy, scanner, and tools for intercepting, analyzing, and exploiting web vulner..."
},
{
"term": "Cache Key Manipulation",
"def": "Techniques exploiting how caches construct keys to achieve poisoning or deception, targeting unkeyed inputs and normalization inconsisten..."
},
{
"term": "CBC Bit Flipping Attack",
"def": "An attack on CBC-mode encryption where modifying ciphertext bytes causes predictable changes in the next decrypted block, enabling conten..."
},
{
"term": "Certificate Pinning Bypass",
"def": "Techniques that neutralize an app's certificate pinning (hooking OkHttp CertificatePinner, X509TrustManager, or iOS NSURLSession trust ch..."
},
{
"term": "Cipher Block Chaining (CBC)",
"def": "An encryption mode where each plaintext block is XORed with the previous ciphertext block before encryption, hiding patterns but vulnerab..."
},
{
"term": "Clickjacking",
"def": "An attack that tricks users into clicking hidden elements from another site by overlaying transparent iframes over deceptive content."
},
{
"term": "Code Injection",
"def": "A vulnerability that allows attackers to inject and execute arbitrary code within an application's runtime environment through functions ..."
},
{
"term": "Command Injection",
"def": "A vulnerability that allows attackers to execute arbitrary operating system commands on a server by injecting malicious input into system..."
},
{
"term": "Content Security Policy (CSP)",
"def": "A browser security mechanism that prevents XSS by specifying which content sources are allowed to load and execute on a web page."
},
{
"term": "Cookie Security Flags",
"def": "Cookie attributes (HttpOnly, Secure, SameSite) that control browser handling, protecting against session hijacking, XSS, and CSRF attacks."
},
{
"term": "Credential Stuffing",
"def": "An automated attack testing stolen credentials from data breaches against other websites, exploiting password reuse across services."
},
{
"term": "Cross-Origin Resource Sharing (CORS)",
"def": "A mechanism allowing servers to specify which origins can access their resources, relaxing Same-Origin Policy. Misconfigurations can expo..."
},
{
"term": "Cross-Site Request Forgery (CSRF)",
"def": "An attack that tricks authenticated users into performing unintended actions on a web application by exploiting the browser's automatic i..."
},
{
"term": "Cross-Site Script Inclusion (XSSI)",
"def": "A vulnerability where sensitive data in JavaScript format can be stolen through cross-origin script inclusion, bypassing Same-Origin Policy."
},
{
"term": "Cross-Site Scripting (XSS)",
"def": "A client-side code injection attack where malicious scripts are injected into trusted websites, executing in victims' browsers to steal d..."
},
{
"term": "Cryptographic Nonce",
"def": "A number used only once in cryptographic communication to prevent replay attacks and ensure each encryption operation produces unique out..."
},
{
"term": "CSRF Token",
"def": "A unique, unpredictable value included in forms or requests that the server validates to ensure the request originated from the legitimat..."
},
{
"term": "CVE (Common Vulnerabilities and Exposures)",
"def": "A publicly available list of disclosed cybersecurity vulnerabilities, each with a unique identifier (CVE-YYYY-NNNNN) for standard reference."
},
{
"term": "CVSS (Common Vulnerability Scoring System)",
"def": "A scoring system providing numerical ratings (0-10) for vulnerability severity based on attack characteristics and impact metrics."
},
{
"term": "CWE (Common Weakness Enumeration)",
"def": "A categorized list of software weakness types (like XSS, SQLi) that cause vulnerabilities, providing a taxonomy for discussing root causes."
},
{
"term": "Deserialization Gadget Chain",
"def": "A technique for exploiting deserialization by chaining existing code fragments in libraries to achieve code execution without injecting n..."
},
{
"term": "Directory Bruteforcing",
"def": "A reconnaissance technique discovering hidden web directories and files by systematically requesting paths from wordlists and analyzing r..."
},
{
"term": "Directory Traversal",
"def": "A vulnerability allowing attackers to navigate outside intended directories to access arbitrary files using path manipulation sequences l..."
},
{
"term": "Django ORM Leak",
"def": "Vulnerabilities where Django ORM field lookups can be manipulated to leak sensitive data through startswith filters, JSON extraction, or ..."
},
{
"term": "DNS Rebinding",
"def": "An attack exploiting DNS to bypass Same-Origin Policy, allowing malicious websites to access internal network resources or localhost serv..."
},
{
"term": "Document Type Definition (DTD)",
"def": "A set of declarations defining XML document structure and entities. DTD entity features enable XXE attacks when external entities are pro..."
},
{
"term": "DOM Clobbering",
"def": "A technique where HTML elements with id or name attributes overwrite JavaScript variables or DOM properties, potentially enabling XSS or ..."
},
{
"term": "DOM-based XSS",
"def": "An XSS attack where the vulnerability exists in client-side JavaScript code that processes untrusted data and writes it to the DOM withou..."
},
{
"term": "Double Encoding",
"def": "URL-encoding characters twice to bypass filters that decode only once, allowing malicious payloads to be decoded by the application."
},
{
"term": "ECB Mode Weakness",
"def": "A vulnerability in ECB encryption mode where identical plaintext blocks produce identical ciphertext blocks, revealing patterns in encryp..."
},
{
"term": "ECDSA (Elliptic Curve Digital Signature Algorithm)",
"def": "A digital signature algorithm using elliptic curve cryptography, providing equivalent security to RSA with significantly smaller key sizes."
},
{
"term": "EdDSA (Edwards-curve Digital Signature Algorithm)",
"def": "A modern digital signature scheme using Edwards curves, designed for high performance and resistance to implementation vulnerabilities."
},
{
"term": "Exploit Chain",
"def": "A sequence of multiple vulnerabilities combined to achieve higher impact than any single vulnerability, often escalating from low to crit..."
},
{
"term": "Exploit Payload",
"def": "The code or data delivered by an exploit to achieve objectives like spawning shells, establishing backdoors, or exfiltrating data."
},
{
"term": "Expression Language Injection",
"def": "A class of vulnerabilities where attackers inject code into expression languages (like JSP EL, SpEL, or OGNL) used by web frameworks to e..."
},
{
"term": "ffuf",
"def": "A fast web fuzzer for directory discovery, parameter brute-forcing, and virtual host enumeration with powerful filtering options."
},
{
"term": "Fingerprinting",
"def": "The process of identifying software, versions, and technologies used by a target to find known vulnerabilities and tailor attacks."
},
{
"term": "Gadget Chain",
"def": "A sequence of existing code fragments within an application that can be chained together during deserialization to achieve code execution..."
},
{
"term": "Galois/Counter Mode (GCM)",
"def": "An authenticated encryption mode combining counter-mode encryption with Galois field authentication, providing both confidentiality and i..."
},
{
"term": "GCM Nonce Reuse",
"def": "A critical vulnerability where reusing a nonce with the same key in AES-GCM encryption completely breaks confidentiality and authentication."
},
{
"term": "Gobuster",
"def": "A fast brute-forcing tool for directories, DNS subdomains, virtual hosts, and S3 buckets, written in Go."
},
{
"term": "Google Dorking",
"def": "Using advanced Google search operators to find sensitive information, exposed files, and vulnerable systems indexed by search engines."
},
{
"term": "GraphQL Batching Attack",
"def": "Exploiting GraphQL's batch operation capability to bypass rate limiting, brute-force credentials in single requests, or cause denial of s..."
},
{
"term": "GraphQL Injection",
"def": "An attacker-controlled GraphQL argument value flowing unsanitized into a resolver's SQL, NoSQL, OS, or backend call, because the schema t..."
},
{
"term": "GraphQL Introspection",
"def": "A GraphQL feature allowing schema queries that reveals all types, fields, and operations. Exposed in production, it aids attacker reconna..."
},
{
"term": "Hash Collision",
"def": "When two different inputs produce the same hash output, potentially allowing attackers to substitute one document for another while maint..."
},
{
"term": "Hashcat",
"def": "The world's fastest GPU-accelerated password recovery tool, supporting hundreds of hash types and multiple attack modes."
},
{
"term": "HMAC (Hash-based Message Authentication Code)",
"def": "A cryptographic construction combining a hash function with a secret key to produce a message authentication code, verifying both integri..."
},
{
"term": "Horizontal Privilege Escalation",
"def": "An access control vulnerability where a user reaches a peer's resources at the same privilege level, usually because an object is referen..."
},
{
"term": "HTTP Request Smuggling",
"def": "A technique exploiting parsing discrepancies between front-end and back-end servers to smuggle hidden HTTP requests that bypass security ..."
},
{
"term": "Initialization Vector (IV)",
"def": "A random or pseudo-random value used with an encryption key to ensure identical plaintexts produce different ciphertexts."
},
{
"term": "Insecure Deserialization",
"def": "A vulnerability where untrusted data is used to abuse the logic of an application's deserialization process, potentially leading to remot..."
},
{
"term": "Insecure Direct Object Reference (IDOR)",
"def": "A vulnerability where user-supplied input directly references internal objects (files, database records) without proper authorization che..."
},
{
"term": "John the Ripper",
"def": "A free, versatile password cracking tool with auto-detection, extensive format support, and powerful rule-based transformations."
},
{
"term": "JSON CSRF",
"def": "A CSRF attack targeting endpoints that accept JSON content-type, often exploiting misconfigured CORS or content-type handling to forge AP..."
},
{
"term": "JSON Web Encryption (JWE)",
"def": "A standard (RFC 7516) for encrypting JWT content into a five-part compact token, adding confidentiality on top of JWS integrity, but only..."
},
{
"term": "JSON Web Signature (JWS)",
"def": "A standard for digitally signing JSON content, providing integrity protection and authentication for JWT payloads."
},
{
"term": "JSON Web Token (JWT)",
"def": "A compact, URL-safe token format for securely transmitting claims between parties, commonly used for stateless authentication in web appl..."
},
{
"term": "JSONP (JSON with Padding)",
"def": "A legacy technique for cross-origin data loading by wrapping JSON in callbacks. Deprecated due to security risks including data theft and..."
},
{
"term": "JWT Algorithm Confusion Attack",
"def": "An attack where the JWT verification algorithm is switched from asymmetric (RS256) to symmetric (HS256), using the public key as the HMAC..."
},
{
"term": "JWT Key Confusion Attack",
"def": "Another name for JWT algorithm confusion: switching an RS256 token to HS256 and signing it with the server's public key as the HMAC secre..."
},
{
"term": "JWT Kid Injection",
"def": "An attack exploiting the JWT \"kid\" (Key ID) header when it's used unsafely in database queries or file paths, enabling SQL injection or p..."
},
{
"term": "JWT None Algorithm Attack",
"def": "An attack exploiting JWT libraries that accept tokens with \"alg\": \"none\", allowing unsigned tokens to be treated as valid."
},
{
"term": "LDAP Injection",
"def": "A vulnerability where user input in LDAP queries allows attackers to modify query logic, potentially bypassing authentication or accessin..."
},
{
"term": "Length Extension Attack",
"def": "An attack against Merkle-Damgård hash functions (MD5, SHA-1, SHA-256) that allows appending data to a message and computing a valid hash ..."
},
{
"term": "Local File Inclusion (LFI)",
"def": "A vulnerability where an application includes local files based on user input, allowing attackers to read sensitive files or execute code..."
},
{
"term": "Log Poisoning",
"def": "An attack technique where malicious code is injected into log files, which are then included through an LFI vulnerability to achieve code..."
},
{
"term": "Log4j JNDI Injection",
"def": "A critical vulnerability in Apache Log4j (Log4Shell) allowing remote code execution through JNDI lookup injection in logged messages."
},
{
"term": "Man-in-the-Middle (MITM)",
"def": "An attack where the adversary gets on-path between two parties (for example by ARP spoofing to become the gateway) and then eavesdrops, m..."
},
{
"term": "Mass Assignment",
"def": "A vulnerability where attackers can modify object properties they shouldn't have access to by including extra parameters in requests that..."
},
{
"term": "Metasploit",
"def": "A penetration testing framework with extensive exploit, payload, and post-exploitation modules for security testing and research."
},
{
"term": "Mutation XSS (mXSS)",
"def": "An XSS variant that bypasses HTML sanitizers by exploiting browser parsing quirks, where benign-looking input mutates into executable Jav..."
},
{
"term": "Node.js Prototype Pollution",
"def": "Prototype pollution in Node.js, where polluting Object.prototype can lead to remote code execution via child_process or template engines."
},
{
"term": "NoSQL Injection",
"def": "An injection attack against NoSQL databases (MongoDB, CouchDB) using query operators like $ne, $gt, or $regex to bypass authentication an..."
},
{
"term": "Nuclei",
"def": "A fast, template-based vulnerability scanner using YAML definitions, highly customizable with a large community template library."
},
{
"term": "Null Byte Injection",
"def": "Exploiting null byte (0x00) handling differences to truncate strings, bypass extension checks, or terminate paths prematurely."
},
{
"term": "OAuth2",
"def": "An authorization framework that enables third-party applications to obtain limited access to user accounts without exposing credentials."
},
{
"term": "OAuth2 Access Token",
"def": "A credential issued by the authorization server that grants the client limited access to protected resources on behalf of the user."
},
{
"term": "OAuth2 Authorization Code Flow",
"def": "The most secure OAuth2 flow where the client receives an authorization code that is exchanged server-side for tokens, keeping secrets sec..."
},
{
"term": "OAuth2 Authorization Server",
"def": "The OAuth2 component that authenticates users, obtains authorization, and issues access tokens to clients after successful authentication."
},
{
"term": "OAuth2 Predictable State",
"def": "A vulnerability where the OAuth2 state parameter can be guessed or predicted, enabling attackers to forge valid authorization callbacks."
},
{
"term": "OAuth2 Redirect URI",
"def": "The URL where the authorization server redirects users after authentication, carrying authorization codes or tokens back to the client ap..."
},
{
"term": "OAuth2 Refresh Token",
"def": "A long-lived credential used to obtain new access tokens without requiring user re-authentication, enabling persistent sessions."
},
{
"term": "OAuth2 Resource Server",
"def": "The OAuth2 component that hosts protected resources and accepts access tokens to authorize API requests from clients."
},
{
"term": "OAuth2 State Fixation",
"def": "An attack that defeats the OAuth2 state parameter's CSRF protection by fixing a known state value into the victim's session, so a callbac..."
},
{
"term": "OAuth2 State Parameter",
"def": "A random value passed through the OAuth2 flow to prevent CSRF attacks by ensuring the callback originates from the same session that init..."
},
{
"term": "OGNL Injection",
"def": "A code injection vulnerability targeting Apache Struts applications where attackers inject OGNL expressions to access Java objects and ex..."
},
{
"term": "Open Redirect",
"def": "A vulnerability where user-controlled input determines redirect destination, enabling attackers to redirect victims to malicious sites fr..."
},
{
"term": "Out-of-Band SQL Injection",
"def": "A SQL injection technique that exfiltrates data through alternative channels like DNS or HTTP requests, useful when direct response is no..."
},
{
"term": "OWASP Top 10",
"def": "A standard document listing the ten most critical web application security risks, published by OWASP and updated periodically based on in..."
},
{
"term": "OWASP ZAP",
"def": "A free, open-source web security scanner from OWASP with proxy, automated scanning, and CI/CD integration capabilities."
},
{
"term": "Padding Oracle Attack",
"def": "A cryptographic attack exploiting information leaked through error messages about padding validity, enabling decryption without knowing t..."
},
{
"term": "Password Salt",
"def": "Random data added to passwords before hashing, ensuring identical passwords produce different hashes and preventing rainbow table attacks."
},
{
"term": "Password Spraying",
"def": "An attack trying common passwords against many accounts with delays between attempts, avoiding lockouts while maximizing credential disco..."
},
{
"term": "Path Traversal",
"def": "A vulnerability that allows attackers to access files outside the intended directory by manipulating file paths with sequences like ../."
},
{
"term": "PBKDF2",
"def": "A key derivation function applying iterated HMAC to passwords. Widely supported but less GPU-resistant than bcrypt, scrypt, or Argon2."
},
{
"term": "PHAR Deserialization",
"def": "A PHP vulnerability where accessing a PHAR archive file triggers automatic deserialization of its metadata, potentially leading to code e..."
},
{
"term": "PHP",
"def": "A server-side scripting language widely used for web development, known for security considerations around type juggling, object injectio..."
},
{
"term": "PHP Object Injection",
"def": "A vulnerability where user input passed to PHP's unserialize() function allows attackers to inject objects that trigger magic methods to ..."
},
{
"term": "PHP Type Juggling",
"def": "Vulnerabilities from PHP's loose type comparisons where automatic type conversion can lead to authentication bypasses using \"magic hash\" ..."
},
{
"term": "PHP Wrappers",
"def": "PHP stream protocols (php://, data://, etc.) that extend file handling. When used with user input, they enable file reading, code executi..."
},
{
"term": "PKCE (Proof Key for Code Exchange)",
"def": "An OAuth 2.0 extension that prevents authorization code interception using a cryptographic challenge-response, required for public client..."
},
{
"term": "PKCS#7 Padding",
"def": "A padding scheme that fills incomplete cipher blocks with bytes indicating the padding length, enabling block cipher encryption of arbitr..."
},
{
"term": "Polyglot Payload",
"def": "A single payload valid in multiple contexts or formats, triggering vulnerabilities regardless of how the application processes the input."
},
{
"term": "postMessage Vulnerability",
"def": "Security issues from improper use of window.postMessage() for cross-origin communication, typically due to missing origin validation or u..."
},
{
"term": "Proof of Concept (PoC)",
"def": "The smallest deterministic demonstration that proves a vulnerability is real and reachable, doing the least it can to be convincing rathe..."
},
{
"term": "Prototype Pollution",
"def": "A JavaScript vulnerability where attackers modify Object.prototype, affecting all objects in the application and potentially enabling pro..."
},
{
"term": "Python Pickle",
"def": "Python's serialization module that can execute arbitrary code during deserialization, making it dangerous for untrusted input."
},
{
"term": "Race Condition",
"def": "A vulnerability where concurrent operations exploit timing windows between security checks and actions, enabling double-spending, bypasse..."
},
{
"term": "Rails Mass Assignment",
"def": "A Rails vulnerability where user-submitted parameters can modify protected model attributes like admin flags when Strong Parameters aren'..."
},
{
"term": "Rails Session Serialization",
"def": "Vulnerabilities from Rails session serialization using Marshal, which can lead to RCE if the secret_key_base is compromised."
},
{
"term": "Rainbow Table",
"def": "A precomputed table of hash values used to reverse hashes back to plaintext, enabling fast password cracking when salts are not used."
},
{
"term": "Reflected XSS",
"def": "A type of XSS where malicious script from the current HTTP request is reflected in the page response without proper sanitization, executi..."
},
{
"term": "Remote File Inclusion (RFI)",
"def": "A vulnerability where an application includes and executes files from remote URLs based on user input, allowing execution of attacker-hos..."
},
{
"term": "Return-Oriented Programming (ROP)",
"def": "An exploitation technique chaining existing code sequences ending in return instructions to bypass non-executable memory protections."
},
{
"term": "RSA Cryptography",
"def": "A widely used asymmetric cryptography system based on the difficulty of factoring large prime numbers, used for encryption and digital si..."
},
{
"term": "Ruby Marshal",
"def": "Ruby's serialization mechanism that can execute code during deserialization through marshal_load or gadget chains in loaded classes."
},
{
"term": "Same-Origin Policy (SOP)",
"def": "A browser security mechanism that restricts how documents from one origin (protocol + host + port) can interact with resources from anoth..."
},
{
"term": "SAML Assertion",
"def": "A digitally signed XML document issued by an identity provider containing statements about a user's authentication status and attributes."
},
{
"term": "SAML Identity Provider (IdP)",
"def": "The trusted authority that authenticates users and issues SAML assertions to service providers in a single sign-on system."
},
{
"term": "SAML NameID",
"def": "The unique identifier for a user within a SAML assertion, typically formatted as an email address, persistent ID, or transient identifier."
},
{
"term": "SAML Service Provider (SP)",
"def": "The application or service that relies on an identity provider for user authentication in a SAML-based single sign-on system."
},
{
"term": "SAMLRequest",
"def": "An XML message sent by a service provider to an identity provider to initiate the authentication process for a user."
},
{
"term": "SAMLResponse",
"def": "An XML message containing the SAML assertion sent from the identity provider back to the service provider after successful authentication."
},
{
"term": "scrypt",
"def": "A password hashing function designed to be memory-intensive, making brute-force attacks expensive on GPUs and specialized hardware."
},
{
"term": "Security Assertion Markup Language (SAML)",
"def": "An XML-based open standard for exchanging authentication and authorization data between an identity provider and a service provider for s..."
},
{
"term": "Server-Side Request Forgery (SSRF)",
"def": "A vulnerability where an attacker can make the server perform HTTP requests to arbitrary destinations, potentially accessing internal ser..."
},
{
"term": "Server-Side Template Injection (SSTI)",
"def": "A vulnerability where user input embedded into server-side templates allows attackers to inject template directives that execute arbitrar..."
},
{
"term": "Session Fixation",
"def": "An attack where the attacker fixes a user's session ID before authentication, then uses the same ID to access the victim's authenticated ..."
},
{
"term": "Session Hijacking",
"def": "An attack where the attacker steals or captures a valid session token through XSS, network sniffing, or other means to impersonate an aut..."
},
{
"term": "Session Injection",
"def": "Getting attacker-controlled data into a user's trusted session, either because the server writes unvalidated input into it or because a c..."
},
{
"term": "SpEL Injection",
"def": "A code injection vulnerability where attackers inject Spring Expression Language (SpEL) expressions to access Spring beans and execute ar..."
},
{
"term": "Spring Actuators",
"def": "Spring Boot endpoints exposing operational data. When unsecured, they can leak credentials, configuration, or enable code execution."
},
{
"term": "SQL Injection",
"def": "A code injection technique that exploits vulnerabilities in an application's database layer by inserting malicious SQL statements into in..."
},
{
"term": "sqlmap",
"def": "An open-source tool automating SQL injection detection and exploitation, supporting data extraction, filesystem access, and command execu..."
},
{
"term": "Stacked Queries",
"def": "A SQL injection technique where multiple SQL statements are executed in sequence by terminating the original query and appending new comm..."
},
{
"term": "Stored XSS",
"def": "A persistent XSS attack where malicious script is permanently stored on the target server (in a database, comment field, etc.) and execut..."
},
{
"term": "Struts DevMode",
"def": "A Struts development feature that exposes OGNL evaluation and debug capabilities, leading to code execution when enabled in production."
},
{
"term": "Subdomain Enumeration",
"def": "The process of discovering subdomains through DNS queries, certificate logs, and brute forcing to find hidden services and attack surfaces."
},
{
"term": "Subdomain Takeover",
"def": "A vulnerability where dangling DNS records point to deprovisioned cloud services, allowing attackers to claim the service and control the..."
},
{
"term": "SVG XSS",
"def": "Cross-site scripting attacks that abuse SVG (Scalable Vector Graphics) elements, which can contain embedded JavaScript via event handlers..."
},
{
"term": "Time-Based Blind SQL Injection",
"def": "A blind SQL injection technique that uses database time delay functions to infer data based on response time differences."
},
{
"term": "Timing Attack",
"def": "A side-channel attack that extracts secrets by measuring data-dependent execution time, such as string or HMAC comparisons that return ea..."
},
{
"term": "TLS Stripping",
"def": "A man-in-the-middle attack that downgrades HTTPS connections to HTTP, allowing attackers to intercept encrypted traffic in plaintext."
},
{
"term": "Unicode Normalization Bypass",
"def": "Union-Based SQL Injection"
},
{
"term": "Vertical Privilege Escalation",
"def": "An access control vulnerability where a user gains a higher privilege level than their account should have, such as a regular user reachi..."
},
{
"term": "WAF Bypass",
"def": "Techniques to evade WAF detection using encoding, case manipulation, alternative syntax, and exploiting parsing differences."
},
{
"term": "Web Application Firewall (WAF)",
"def": "A filter that inspects HTTP requests as text and blocks those matching attack signatures or anomaly rules, with the key limitation that i..."
},
{
"term": "Web Cache Deception",
"def": "An attack that tricks caches into storing a victim's sensitive content by exploiting URL parsing differences between the cache and applic..."
},
{
"term": "Web Cache Poisoning",
"def": "An attack that manipulates cache behavior to store malicious responses served to other users, using unkeyed inputs that affect responses ..."
},
{
"term": "Wireshark",
"def": "A packet capture and inspection tool for recording and examining network traffic, live or from saved files, across hundreds of protocols."
},
{
"term": "XML External Entity (XXE)",
"def": "A vulnerability in XML parsers where external entities can be defined to read local files, perform SSRF, or cause denial of service."
},
{
"term": "XML Signature Wrapping",
"def": "An attack that exploits XML signature validation by moving or copying signed elements, tricking the application into using unsigned attac..."
},
{
"term": "XPath Injection",
"def": "A vulnerability where user input in XPath queries allows attackers to manipulate query logic to access unauthorized data from XML documents."
},
{
"term": "XS-Leak (Cross-Site Leak)",
"def": "A class of attacks that infer sensitive cross-origin information by exploiting browser side-channel behaviors like timing, error events, ..."
},
{
"term": "XSLT Injection",
"def": "A vulnerability where malicious content injected into XSLT stylesheets can lead to file disclosure, SSRF, or code execution through exten..."
}
];
export const CATALOG = [
{
"name": "OS command injection",
"sev": "High",
"cwe": [
"CWE-77",
"CWE-78",
"CWE-116"
]
},
{
"name": "SQL injection",
"sev": "High",
"cwe": [
"CWE-89",
"CWE-94",
"CWE-116"
]
},
{
"name": "SQL injection (second order)",
"sev": "High",
"cwe": [
"CWE-89",
"CWE-94",
"CWE-116"
]
},
{
"name": "ASP.NET tracing enabled",
"sev": "High",
"cwe": [
"CWE-10",
"CWE-11"
]
},
{
"name": "File path traversal",
"sev": "High",
"cwe": [
"CWE-22",
"CWE-23",
"CWE-35",
"CWE-36"
]
},
{
"name": "XML external entity injection",
"sev": "High",
"cwe": [
"CWE-611"
]
},
{
"name": "LDAP injection",
"sev": "High",
"cwe": [
"CWE-90",
"CWE-116"
]
},
{
"name": "XPath injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-116",
"CWE-159",
"CWE-643"
]
},
{
"name": "XML injection",
"sev": "Medium",
"cwe": [
"CWE-91",
"CWE-116",
"CWE-159",
"CWE-611",
"CWE-776"
]
},
{
"name": "ASP.NET debugging enabled",
"sev": "Medium",
"cwe": [
"CWE-11"
]
},
{
"name": "Broken access control",
"sev": "Information",
"cwe": [
"CWE-284"
]
},
{
"name": "HTTP PUT method is enabled",
"sev": "High",
"cwe": [
"CWE-650"
]
},
{
"name": "Out-of-band resource load (HTTP)",
"sev": "High",
"cwe": [
"CWE-610",
"CWE-918"
]
},
{
"name": "File path manipulation",
"sev": "High",
"cwe": [
"CWE-22",
"CWE-23",
"CWE-35",
"CWE-36"
]
},
{
"name": "PHP code injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-116",
"CWE-159"
]
},
{
"name": "Server-side JavaScript code injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "Perl code injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "Ruby code injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "Python code injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "Expression Language injection",
"sev": "High",
"cwe": [
"CWE-116",
"CWE-159",
"CWE-917"
]
},
{
"name": "Unidentified code injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "Server-side template injection",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "SSI injection",
"sev": "High",
"cwe": [
"CWE-96",
"CWE-116",
"CWE-159"
]
},
{
"name": "React Server Components remote code execution (React2Shell)",
"sev": "High",
"cwe": [
"CWE-502"
]
},
{
"name": "Cross-site scripting (stored)",
"sev": "High",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "HTTP request smuggling",
"sev": "High",
"cwe": [
"CWE-444"
]
},
{
"name": "Client-side desync",
"sev": "High",
"cwe": [
"CWE-444"
]
},
{
"name": "Web cache poisoning",
"sev": "High",
"cwe": [
"CWE-436"
]
},
{
"name": "HTTP response header injection",
"sev": "High",
"cwe": [
"CWE-113"
]
},
{
"name": "Cross-site scripting (reflected)",
"sev": "High",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side template injection",
"sev": "High",
"cwe": [
"CWE-116",
"CWE-159"
]
},
{
"name": "Cross-site scripting (DOM-based)",
"sev": "High",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "Cross-site scripting (reflected DOM-based)",
"sev": "High",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "Cross-site scripting (stored DOM-based)",
"sev": "High",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side prototype pollution",
"sev": "Information",
"cwe": [
"CWE-1321"
]
},
{
"name": "JavaScript injection (DOM-based)",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "JavaScript injection (reflected DOM-based)",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "JavaScript injection (stored DOM-based)",
"sev": "High",
"cwe": [
"CWE-94",
"CWE-95",
"CWE-116"
]
},
{
"name": "Path-relative style sheet import",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "Client-side SQL injection (DOM-based)",
"sev": "High",
"cwe": [
"CWE-89",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side SQL injection (reflected DOM-based)",
"sev": "High",
"cwe": [
"CWE-89",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side SQL injection (stored DOM-based)",
"sev": "High",
"cwe": [
"CWE-89",
"CWE-116",
"CWE-159"
]
},
{
"name": "WebSocket URL poisoning (DOM-based)",
"sev": "High",
"cwe": [
"CWE-345",
"CWE-346",
"CWE-441"
]
},
{
"name": "WebSocket URL poisoning (reflected DOM-based)",
"sev": "High",
"cwe": [
"CWE-345",
"CWE-346",
"CWE-441"
]
},
{
"name": "WebSocket URL poisoning (stored DOM-based)",
"sev": "High",
"cwe": [
"CWE-345",
"CWE-346",
"CWE-441"
]
},
{
"name": "Local file path manipulation (DOM-based)",
"sev": "High",
"cwe": [
"CWE-22",
"CWE-73"
]
},
{
"name": "Local file path manipulation (reflected DOM-based)",
"sev": "High",
"cwe": [
"CWE-22",
"CWE-73"
]
},
{
"name": "Local file path manipulation (stored DOM-based)",
"sev": "High",
"cwe": [
"CWE-22",
"CWE-73"
]
},
{
"name": "Client-side XPath injection (DOM-based)",
"sev": "Low",
"cwe": [
"CWE-79",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side XPath injection (reflected DOM-based)",
"sev": "Low",
"cwe": [
"CWE-79",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side XPath injection (stored DOM-based)",
"sev": "Low",
"cwe": [
"CWE-79",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side JSON injection (DOM-based)",
"sev": "Low",
"cwe": [
"CWE-79",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side JSON injection (reflected DOM-based)",
"sev": "Low",
"cwe": [
"CWE-79",
"CWE-116",
"CWE-159"
]
},
{
"name": "Client-side JSON injection (stored DOM-based)",
"sev": "Low",
"cwe": [
"CWE-79",
"CWE-116",
"CWE-159"
]
},
{
"name": "Flash cross-domain policy",
"sev": "High",
"cwe": [
"CWE-942"
]
},
{
"name": "Silverlight cross-domain policy",
"sev": "High",
"cwe": [
"CWE-942"
]
},
{
"name": "Content security policy: allowlisted script resources",
"sev": "Information",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "Content security policy: allows untrusted script execution",
"sev": "Information",
"cwe": [
"CWE-79",
"CWE-80",
"CWE-116",
"CWE-159"
]
},
{
"name": "Content security policy: allows untrusted style execution",
"sev": "Information",
"cwe": [
"CWE-116",
"CWE-159"
]
},
{
"name": "Content security policy: malformed syntax",
"sev": "Information",
"cwe": []
},
{
"name": "Content security policy: allows clickjacking",
"sev": "Information",
"cwe": [
"CWE-693",
"CWE-1021"
]
},
{
"name": "Content security policy: allows form hijacking",
"sev": "Information",
"cwe": [
"CWE-116"
]
},
{
"name": "Content security policy: not enforced",
"sev": "Information",
"cwe": []
},
{
"name": "GraphQL endpoint found",
"sev": "Information",
"cwe": []
},
{
"name": "GraphQL endpoint discovered",
"sev": "Information",
"cwe": []
},
{
"name": "GraphQL introspection enabled",
"sev": "Low",
"cwe": [
"CWE-200"
]
},
{
"name": "GraphQL suggestions enabled",
"sev": "Low",
"cwe": [
"CWE-200"
]
},
{
"name": "GraphQL content type not validated",
"sev": "Low",
"cwe": [
"CWE-352"
]
},
{
"name": "Cross-origin resource sharing",
"sev": "Information",
"cwe": [
"CWE-942"
]
},
{
"name": "Cross-origin resource sharing: arbitrary origin trusted",
"sev": "High",
"cwe": [
"CWE-942"
]
},
{
"name": "Cross-origin resource sharing: unencrypted origin trusted",
"sev": "Low",
"cwe": [
"CWE-942"
]
},
{
"name": "Cross-origin resource sharing: all subdomains trusted",
"sev": "Low",
"cwe": [
"CWE-942"
]
},
{
"name": "Web cache deception",
"sev": "Medium",
"cwe": []
},
{
"name": "Cross-site request forgery",
"sev": "Medium",
"cwe": [
"CWE-352"
]
},
{
"name": "SMTP header injection",
"sev": "Medium",
"cwe": [
"CWE-93",
"CWE-159"
]
},
{
"name": "JWT signature not verified",
"sev": "High",
"cwe": [
"CWE-345",
"CWE-347"
]
},
{
"name": "JWT none algorithm supported",
"sev": "High",
"cwe": [
"CWE-345"
]
},
{
"name": "JWT self-signed JWK header supported",
"sev": "High",
"cwe": []
},
{
"name": "JWT weak HMAC secret",
"sev": "High",
"cwe": []
},
{
"name": "JWT arbitrary jku header supported",
"sev": "High",
"cwe": []
},
{
"name": "JWT arbitrary x5u header supported",
"sev": "High",
"cwe": []
},
{
"name": "Cleartext submission of password",
"sev": "High",
"cwe": [
"CWE-319"
]
},
{
"name": "External service interaction (DNS)",
"sev": "Information",
"cwe": [
"CWE-918",
"CWE-406"
]
},
{
"name": "External service interaction (HTTP)",
"sev": "High",
"cwe": [
"CWE-918",
"CWE-406"
]
},
{
"name": "External service interaction (SMTP)",
"sev": "Information",
"cwe": [
"CWE-16",
"CWE-406"
]
},
{
"name": "Referer-dependent response",
"sev": "Information",
"cwe": [
"CWE-16",
"CWE-213"
]
},
{
"name": "Spoofable client IP address",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "User agent-dependent response",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "Password returned in later response",
"sev": "Medium",
"cwe": [
"CWE-204"
]
},
{
"name": "Password submitted using GET method",
"sev": "Low",
"cwe": [
"CWE-598"
]
},
{
"name": "Password returned in URL query string",
"sev": "Low",
"cwe": [
"CWE-598"
]
},
{
"name": "SQL statement in request parameter",
"sev": "Medium",
"cwe": [
"CWE-598"
]
},
{
"name": "Cross-domain POST",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "ASP.NET ViewState without MAC enabled",
"sev": "High",
"cwe": [
"CWE-642"
]
},
{
"name": "XML entity expansion",
"sev": "Medium",
"cwe": [
"CWE-776"
]
},
{
"name": "Long redirection response",
"sev": "Information",
"cwe": [
"CWE-698"
]
},
{
"name": "Serialized object in HTTP message",
"sev": "High",
"cwe": [
"CWE-502"
]
},
{
"name": "Duplicate cookies set",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "Input returned in response (stored)",
"sev": "Information",
"cwe": [
"CWE-20",
"CWE-116"
]
},
{
"name": "Input returned in response (reflected)",
"sev": "Information",
"cwe": [
"CWE-20",
"CWE-116"
]
},
{
"name": "Suspicious input transformation (reflected)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "Suspicious input transformation (stored)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "Request URL override",
"sev": "Information",
"cwe": [
"CWE-436"
]
},
{
"name": "Vulnerable JavaScript dependency",
"sev": "Low",
"cwe": [
"CWE-1104"
]
},
{
"name": "Open redirection (reflected)",
"sev": "Low",
"cwe": [
"CWE-601"
]
},
{
"name": "Open redirection (stored)",
"sev": "Medium",
"cwe": [
"CWE-601"
]
},
{
"name": "Open redirection (DOM-based)",
"sev": "Low",
"cwe": [
"CWE-601"
]
},
{
"name": "Open redirection (reflected DOM-based)",
"sev": "Low",
"cwe": [
"CWE-601"
]
},
{
"name": "Open redirection (stored DOM-based)",
"sev": "Medium",
"cwe": [
"CWE-601"
]
},
{
"name": "TLS cookie without secure flag set",
"sev": "Medium",
"cwe": [
"CWE-614"
]
},
{
"name": "Cookie scoped to parent domain",
"sev": "Low",
"cwe": [
"CWE-16"
]
},
{
"name": "Cross-domain Referer leakage",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "Cross-domain script include",
"sev": "Information",
"cwe": [
"CWE-829"
]
},
{
"name": "Cookie without HttpOnly flag set",
"sev": "Low",
"cwe": [
"CWE-16"
]
},
{
"name": "Session token in URL",
"sev": "Medium",
"cwe": [
"CWE-200",
"CWE-384",
"CWE-598"
]
},
{
"name": "Password field with autocomplete enabled",
"sev": "Low",
"cwe": [
"CWE-200"
]
},
{
"name": "Password value set in cookie",
"sev": "Medium",
"cwe": [
"CWE-287"
]
},
{
"name": "File upload functionality",
"sev": "Information",
"cwe": [
"CWE-434"
]
},
{
"name": "Frameable response (potential Clickjacking)",
"sev": "Information",
"cwe": [
"CWE-693",
"CWE-1021"
]
},
{
"name": "Browser cross-site scripting filter disabled",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "HTTP TRACE method is enabled",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "Cookie manipulation (DOM-based)",
"sev": "Low",
"cwe": [
"CWE-565",
"CWE-829"
]
},
{
"name": "Cookie manipulation (reflected DOM-based)",
"sev": "Low",
"cwe": [
"CWE-565",
"CWE-829"
]
},
{
"name": "Cookie manipulation (stored DOM-based)",
"sev": "Low",
"cwe": [
"CWE-565",
"CWE-829"
]
},
{
"name": "Ajax request header manipulation (DOM-based)",
"sev": "Low",
"cwe": [
"CWE-116"
]
},
{
"name": "Ajax request header manipulation (reflected DOM-based)",
"sev": "Low",
"cwe": [
"CWE-116"
]
},
{
"name": "Ajax request header manipulation (stored DOM-based)",
"sev": "Low",
"cwe": [
"CWE-116"
]
},
{
"name": "Denial of service (DOM-based)",
"sev": "Information",
"cwe": [
"CWE-400"
]
},
{
"name": "Denial of service (reflected DOM-based)",
"sev": "Information",
"cwe": [
"CWE-400"
]
},
{
"name": "Denial of service (stored DOM-based)",
"sev": "Low",
"cwe": [
"CWE-400"
]
},
{
"name": "HTML5 web message manipulation (DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "HTML5 web message manipulation (reflected DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "HTML5 web message manipulation (stored DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "HTML5 storage manipulation (DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "HTML5 storage manipulation (reflected DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "HTML5 storage manipulation (stored DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "Link manipulation (DOM-based)",
"sev": "Low",
"cwe": [
"CWE-20"
]
},
{
"name": "Link manipulation (reflected DOM-based)",
"sev": "Low",
"cwe": [
"CWE-20"
]
},
{
"name": "Link manipulation (stored DOM-based)",
"sev": "Low",
"cwe": [
"CWE-20"
]
},
{
"name": "Link manipulation (reflected)",
"sev": "Information",
"cwe": [
"CWE-73",
"CWE-20"
]
},
{
"name": "Link manipulation (stored)",
"sev": "Information",
"cwe": [
"CWE-73",
"CWE-20"
]
},
{
"name": "Document domain manipulation (DOM-based)",
"sev": "Medium",
"cwe": [
"CWE-20"
]
},
{
"name": "Document domain manipulation (reflected DOM-based)",
"sev": "Medium",
"cwe": [
"CWE-20"
]
},
{
"name": "Document domain manipulation (stored DOM-based)",
"sev": "Medium",
"cwe": [
"CWE-20"
]
},
{
"name": "DOM data manipulation (DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "DOM data manipulation (reflected DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "DOM data manipulation (stored DOM-based)",
"sev": "Information",
"cwe": [
"CWE-20"
]
},
{
"name": "CSS injection (reflected)",
"sev": "Medium",
"cwe": [
"CWE-73",
"CWE-20"
]
},
{
"name": "CSS injection (stored)",
"sev": "Medium",
"cwe": [
"CWE-73",
"CWE-20"
]
},
{
"name": "Client-side HTTP parameter pollution (reflected)",
"sev": "Low",
"cwe": [
"CWE-233",
"CWE-20"
]
},
{
"name": "Client-side HTTP parameter pollution (stored)",
"sev": "Low",
"cwe": [
"CWE-233",
"CWE-20"
]
},
{
"name": "Form action hijacking (reflected)",
"sev": "Medium",
"cwe": [
"CWE-73",
"CWE-20"
]
},
{
"name": "Form action hijacking (stored)",
"sev": "Medium",
"cwe": [
"CWE-73",
"CWE-20"
]
},
{
"name": "Database connection string disclosed",
"sev": "Medium",
"cwe": [
"CWE-15",
"CWE-497"
]
},
{
"name": "Source code disclosure",
"sev": "Low",
"cwe": [
"CWE-18",
"CWE-200",
"CWE-388",
"CWE-540",
"CWE-541",
"CWE-615"
]
},
{
"name": "Backup file",
"sev": "Information",
"cwe": [
"CWE-530"
]
},
{
"name": "Directory listing",
"sev": "Information",
"cwe": [
"CWE-538",
"CWE-548"
]
},
{
"name": "Email addresses disclosed",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "Private IP addresses disclosed",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "Social security numbers disclosed",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "Credit card numbers disclosed",
"sev": "Information",
"cwe": [
"CWE-200",
"CWE-388"
]
},
{
"name": "Private key disclosed",
"sev": "Information",
"cwe": [
"CWE-200",
"CWE-388"
]
},
{
"name": "Robots.txt file",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "Json Web Key Set disclosed",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "JWT private key disclosed",
"sev": "High",
"cwe": [
"CWE-200"
]
},
{
"name": "OpenAPI definition found (active scan check)",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "OpenAPI definition found (passive scan check)",
"sev": "Information",
"cwe": [
"CWE-200"
]
},
{
"name": "Cacheable HTTPS response",
"sev": "Information",
"cwe": [
"CWE-524",
"CWE-525"
]
},
{
"name": "Base64-encoded data in parameter",
"sev": "Information",
"cwe": [
"CWE-310",
"CWE-311"
]
},
{
"name": "Multiple content types specified",
"sev": "Information",
"cwe": [
"CWE-436"
]
},
{
"name": "HTML does not specify charset",
"sev": "Information",
"cwe": [
"CWE-16",
"CWE-436"
]
},
{
"name": "HTML uses unrecognized charset",
"sev": "Information",
"cwe": [
"CWE-16",
"CWE-436"
]
},
{
"name": "Content type incorrectly stated",
"sev": "Low",
"cwe": [
"CWE-16",
"CWE-436"
]
},
{
"name": "Content type is not specified",
"sev": "Information",
"cwe": [
"CWE-16"
]
},
{
"name": "TLS certificate",
"sev": "Medium",
"cwe": [
"CWE-295",
"CWE-326",
"CWE-327"
]
},
{
"name": "Unencrypted communications",
"sev": "Low",
"cwe": [
"CWE-326"
]
},
{
"name": "Strict transport security not enforced",
"sev": "Low",
"cwe": [
"CWE-523"
]
},
{
"name": "Mixed content",
"sev": "Information",
"cwe": [
"CWE-16",
"CWE-319"
]
},
{
"name": "Hidden HTTP 2",
"sev": "Information",
"cwe": [
"CWE-912"
]
},
{
"name": "Extension generated issue",
"sev": "Information",
"cwe": []
},
{
"name": "Manually generated issue",
"sev": "Information",
"cwe": []
},
{
"name": "BCheck generated issue",
"sev": "Information",
"cwe": []
},
{
"name": "Bambda generated issue",
"sev": "Information",
"cwe": []
}
];
export const WSTG = [
"1. About",
"2. Introduction",
"2.1 Purpose and Scope",
"2.2 Why Web Application Security Testing Matters",
"2.3 Who Should Use This Guide",
"2.4 Core Principles of Effective Security Testing",
"2.5 How the Guide Is Organized",
"2.6 How to Reference WSTG Scenarios",
"2.7 Feedback and Comments",
"2.8 Related OWASP Projects",
"3. The OWASP Testing Framework",
"3.1 The Web Security Testing Framework",
"3.2 Testing Activities",
"3.3 Requirements and Policy Review",
"3.4 Design, Architecture, and Threat Modeling",
"3.5 Code-Level Review and Analysis",
"3.6 Dynamic and Penetration Testing",
"3.7 Continuous Integration Pipeline Testing",
"3.8 Continuous and Crowd-Sourced Testing",
"3.9 Matching Activity to Cadence",
"3.10 Where to Start",
"3.11 Bug Bounty Programs as a Testing Technique",
"3.12 Human-AI Collaborative Testing",
"4. Introduction and Objectives",
"5. Information Gathering",
"5.1 Conduct Search Engine Reconnaissance for Information Leakage",
"5.2 Fingerprint Web Server",
"5.3 Review Webserver Metafiles for Information Leakage",
"5.4 Attack Surface Identification",
"5.5 Review Web Page Content for Information Leakage",
"5.6 Identify Application Entry Points",
"5.7 Map Execution Paths Through Application",
"5.8 Fingerprint Web Application Framework",
"5.9 Map Application Architecture",
"6. Configuration and Deployment Management",
"6.1 Network Infrastructure Configuration",
"6.2 Application Platform Configuration",
"6.3 Review Old Backup and Unreferenced Files for Sensitive Information",
"6.4 Enumerate Infrastructure and Application Admin Interfaces",
"6.5 HTTP Methods",
"6.6 HTTP Strict Transport Security",
"6.7 File Permissions",
"6.8 Subdomain Takeover",
"6.9 Cloud Storage",
"6.10 Content Security Policy",
"6.11 Path Confusion",
"6.12 Additional Browser Security Controls",
"6.13 Feature Flag Security Bypass",
"6.14 Web Cache Poisoning",
"7. Identity Management",
"7.1 Role Definitions",
"7.2 User Registration Process",
"7.3 Account Provisioning Process",
"7.4 Account Enumeration and Guessable User Account",
"7.5 Email Address Verification",
"8. Authentication",
"8.1 Default Credentials",
"8.2 Weak Lock Out Mechanism",
"8.3 Bypassing Authentication Schema",
"8.4 Vulnerable Remember Password",
"8.5 Browser Cache Weaknesses",
"8.6 Weak Authentication Methods",
"8.7 Weak Security Question Answer",
"8.8 Weak Password Change or Reset Functionalities",
"8.9 Weaker Authentication in Alternative Channel",
"8.10 Multi-Factor Authentication (MFA)",
"8.11 SAML Authentication",
"8.12 Passkeys and WebAuthn",
"8.13 OpenID Connect Relying Party",
"9. Authorization",
"9.1 Directory Traversal and File Include",
"9.2 Bypassing Authorization Schema",
"9.3 Privilege Escalation",
"9.4 Insecure Direct Object References",
"9.5 OAuth Weaknesses",
"9.5.1 OAuth Authorization Server Weaknesses",
"9.5.2 OAuth Client Weaknesses",
"10. Session Management",
"10.1 Session Management Schema",
"10.2 Cookies Attributes",
"10.3 Session Fixation",
"10.4 Exposed Session Variables",
"10.5 Cross Site Request Forgery",
"10.6 Logout Functionality",
"10.7 Session Timeout",
"10.8 Session Puzzling",
"10.9 Session Hijacking",
"10.10 JSON Web Tokens",
"10.11 Concurrent Sessions",
"11. Injection",
"11.1 Reflected Cross Site Scripting",
"11.2 Stored Cross Site Scripting",
"11.3 HTTP Parameter Pollution",
"11.4 SQL Injection",
"11.4.1 Oracle",
"11.4.2 MySQL",
"11.4.3 SQL Server",
"11.4.4 PostgreSQL",
"11.4.5 MS Access",
"11.4.6 NoSQL Injection",
"11.4.7 ORM Injection",
"11.5 LDAP Injection",
"11.6 XML Injection",
"11.7 SSI Injection",
"11.8 XPath Injection",
"11.9 IMAP SMTP Injection",
"11.10 Code Injection",
"11.10.1 File Inclusion",
"11.11 Command Injection",
"11.12 Format String Injection",
"11.13 Incubated Vulnerability",
"11.14 HTTP Response Splitting",
"11.15 HTTP Request Smuggling",
"11.16 Host Header Injection",
"11.17 Server-side Template Injection",
"11.18 Server-Side Request Forgery",
"11.19 Mass Assignment",
"11.20 CSV Injection",
"11.21 Prototype Pollution",
"11.22 Insecure Deserialization",
"11.23 Server-side URL Redirect",
"11.24 Unicode Normalization and Case Mapping",
"11.25 JSON Parser Differentials",
"11.26 Server-side Document Rendering Injection",
"11.27 Regular Expression Denial of Service",
"12. Error Handling",
"12.1 Improper Error Handling",
"13. Weak Cryptography",
"13.1 Weak Transport Layer Security",
"13.2 Padding Oracle",
"13.3 Sensitive Information Sent via Unencrypted Channels",
"13.4 Weak Cryptographic Primitives",
"14. Business Logic",
"14.0 Introduction to Business Logic",
"14.1 Business Logic Data Validation",
"14.2 Ability to Forge Requests",
"14.3 Integrity Checks",
"14.4 Process Timing",
"14.5 Number of Times a Function Can Be Used Limits",
"14.6 Circumvention of Work Flows",
"14.7 Defenses Against Application Misuse",
"14.8 Upload of Unexpected File Types",
"14.9 Upload of Malicious Files",
"14.10 Payment Functionality",
"14.11 Denial of Inventory",
"15. Client-side",
"15.1 DOM-Based Cross Site Scripting",
"15.1.1 Self DOM Based Cross Site Scripting",
"15.2 JavaScript Execution",
"15.3 HTML Injection",
"15.4 Client-side URL Redirect",
"15.5 CSS Injection",
"15.6 Client-side Resource Manipulation",
"15.7 Cross Origin Resource Sharing",
"15.8 Clickjacking",
"15.9 WebSockets",
"15.10 Web Messaging",
"15.11 Browser Storage",
"15.12 Cross Site Script Inclusion",
"15.13 Reverse Tabnabbing",
"15.14 Client-side Template Injection",
"15.15 DOM Clobbering",
"15.16 Cross-Site Leaks",
"15.17 Client-side Path Traversal",
"15.18 Service Workers",
"15.19 DNS Rebinding",
"15.20 Server-Sent Events",
"16. API Testing",
"16.0 API Testing Overview",
"16.1 API Reconnaissance",
"16.2 API Broken Object Level Authorization",
"16.3 Excessive Data Exposure",
"16.4 API Broken Function Level Authorization",
"16.5 Testing API Authentication Mechanisms",
"16.6 API Rate Limiting and Resource Consumption",
"16.7 API Mass Assignment",
"16.9 Inbound Webhooks",
"16.10 gRPC",
"16.99 GraphQL",
"17. WebAssembly Testing",
"17.0 WebAssembly Testing Overview",
"17.1 WebAssembly Reconnaissance",
"17.2 WebAssembly Static Analysis",
"17.3 WebAssembly Dynamic Analysis",
"17.4 WebAssembly Memory Corruption",
"17.5 WebAssembly Host Boundary and WASI Misconfigurations"
];
