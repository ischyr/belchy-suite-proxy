//! Product names and versions that a site gives away: headers, error pages, generator tags, script
//! banners, file names, `?ver=` marks, exposed package files.
//!
//! `read` turns one response into sightings. A sighting either has the product's names in the CVE
//! list (`keys`), or a package name and the platform it belongs to (`eco`), or neither: then it is
//! only a string with a version in it, which the AI may recognise.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::cvedb::norm;

const MAX_TEXT: usize = 160;
const MAX_LOOSE: usize = 14;
/// assets read from one page
const MAX_URLS: usize = 400;

pub struct Page<'a> {
    pub host: &'a str,
    /// path and query
    pub path: &'a str,
    pub referer: Option<&'a str>,
    pub headers: &'a [(String, String)],
    pub body: &'a str,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sight {
    pub host: String,
    pub name: String,
    pub version: String,
    /// `vendor:product` names in the CVE list
    pub keys: Vec<String>,
    /// "wordpress", "node.js", "php": look the name up among this platform's packages
    pub eco: &'static str,
    /// where it was: "Server header", "script file name"…
    pub place: String,
    /// the text it was read from
    pub text: String,
    /// built by a Linux distribution, which fixes bugs without changing the version
    pub distro: bool,
    /// the version belongs to something near by, not surely to this product (`?ver=`)
    pub weak: bool,
    /// a guess from a file name: worth keeping only when the CVE list knows the name
    pub guess: bool,
}

/// (display name, other spellings, names in the CVE list, numbers a full version has)
type Known = (&'static str, &'static [&'static str], &'static [&'static str], usize);

const KNOWN: &[Known] = &[
    ("Apache HTTP Server", &["apache", "httpd", "apachehttpd"], &["apache:http_server"], 3),
    ("nginx", &[], &["f5:nginx", "nginx:nginx", "f5:nginx_open_source"], 3),
    ("OpenResty", &[], &["openresty:openresty"], 3),
    ("Microsoft IIS", &["iis", "microsoftiis"], &["microsoft:internet_information_services", "microsoft:internet_information_server"], 2),
    ("lighttpd", &[], &["lighttpd:lighttpd"], 3),
    ("LiteSpeed", &["litespeedwebserver"], &["litespeedtech:litespeed_web_server"], 2),
    ("OpenLiteSpeed", &[], &["litespeedtech:openlitespeed"], 3),
    ("Caddy", &[], &["caddyserver:caddy"], 3),
    ("Apache Tomcat", &["tomcat"], &["apache:tomcat"], 3),
    ("Eclipse Jetty", &["jetty"], &["eclipse:jetty"], 3),
    ("Apache Traffic Server", &["ats", "apachetrafficserver"], &["apache:traffic_server"], 3),
    ("HAProxy", &[], &["haproxy:haproxy"], 3),
    ("Varnish", &["varnishcache"], &["varnish-software:varnish_cache", "varnish_cache_project:varnish_cache", "varnish-cache:varnish"], 3),
    ("Squid", &[], &["squid-cache:squid"], 2),
    ("Envoy", &[], &["envoyproxy:envoy"], 3),
    ("OpenSSL", &[], &["openssl:openssl"], 3),
    ("PHP", &[], &["php:php"], 3),
    ("Python", &["cpython"], &["python:python"], 3),
    ("Ruby", &[], &["ruby-lang:ruby"], 3),
    ("Perl", &[], &["perl:perl"], 3),
    ("Node.js", &["node", "nodejs"], &["nodejs:node.js"], 3),
    ("ASP.NET", &[], &["microsoft:asp.net"], 3),
    (".NET Framework", &["netframework", "microsoftnetframework"], &["microsoft:.net_framework"], 2),
    ("ASP.NET Core", &[], &["microsoft:asp.net_core"], 3),
    ("Gunicorn", &[], &["gunicorn:gunicorn"], 3),
    ("Uvicorn", &[], &["encode:uvicorn"], 3),
    ("Werkzeug", &[], &["palletsprojects:werkzeug"], 3),
    ("Flask", &[], &["palletsprojects:flask"], 3),
    ("Django", &[], &["djangoproject:django"], 3),
    ("Tornado", &["tornadoserver"], &["tornadoweb:tornado"], 3),
    ("aiohttp", &[], &["aiohttp:aiohttp"], 3),
    ("Ruby on Rails", &["rails"], &["rubyonrails:rails"], 3),
    ("Phusion Passenger", &["passenger", "phusionpassenger"], &["phusion:passenger"], 3),
    ("Puma", &[], &["puma:puma"], 3),
    ("Laravel", &[], &["laravel:framework", "laravel:laravel"], 3),
    ("Symfony", &[], &["sensiolabs:symfony"], 3),
    ("Express", &[], &["openjsf:express", "expressjs:express"], 3),
    ("Next.js", &["nextjs"], &["vercel:next.js"], 3),
    ("Nuxt", &["nuxtjs"], &["nuxt:nuxt"], 3),
    ("Oracle WebLogic", &["weblogic", "weblogicserver"], &["oracle:weblogic_server"], 4),
    ("IBM WebSphere", &["websphere", "websphereapplicationserver"], &["ibm:websphere_application_server"], 4),
    ("IBM HTTP Server", &["ibmhttpserver"], &["ibm:http_server"], 4),
    ("JBoss EAP", &["jbosseap"], &["redhat:jboss_enterprise_application_platform"], 3),
    ("WildFly", &[], &["redhat:wildfly"], 3),
    ("Undertow", &[], &["redhat:undertow"], 3),
    ("GlassFish", &["glassfishserveropensourceedition", "oracleglassfishserver"], &["oracle:glassfish_server", "eclipse:glassfish"], 3),
    ("Payara", &["payaraserver"], &["payara:payara"], 3),
    ("Zope", &[], &["zope:zope"], 3),
    ("Adobe ColdFusion", &["coldfusion"], &["adobe:coldfusion"], 2),
    ("ModSecurity", &["modsecurityforapache"], &["trustwave:modsecurity", "owasp:modsecurity", "owasp-modsecurity:modsecurity"], 3),
    ("mod_wsgi", &[], &["modwsgi:mod_wsgi"], 3),
    ("mod_perl", &[], &["apache:mod_perl"], 3),
    ("mod_jk", &[], &["apache:tomcat_jk_connector", "apache:mod_jk"], 3),
    ("mod_fcgid", &[], &["apache:mod_fcgid"], 3),
    ("mod_python", &[], &["apache:mod_python"], 3),
    ("Subversion mod_dav_svn", &["svn"], &["apache:mod_dav_svn"], 3),
    // content management and applications
    ("WordPress", &[], &["wordpress:wordpress"], 2),
    ("Slider Revolution", &["revslider"], &["themepunch:slider_revolution", "revolution_slider:slider_revolution"], 3),
    ("Drupal", &[], &["drupal:drupal"], 2),
    ("Joomla", &["joomlaopensourcecontentmanagement"], &["joomla:joomla!", "joomla:joomla"], 3),
    ("Magento", &[], &["magento:magento", "adobe:commerce"], 3),
    ("PrestaShop", &[], &["prestashop:prestashop"], 3),
    ("OpenCart", &[], &["opencart:opencart"], 3),
    ("TYPO3", &["typo3cms"], &["typo3:typo3"], 2),
    ("Moodle", &[], &["moodle:moodle"], 2),
    ("MediaWiki", &[], &["mediawiki:mediawiki"], 3),
    ("Ghost", &[], &["ghost:ghost"], 2),
    ("Umbraco", &[], &["umbraco:umbraco_cms"], 3),
    ("DNN", &["dotnetnuke"], &["dnnsoftware:dotnetnuke"], 3),
    ("Liferay Portal", &["liferay", "liferaycommunityeditionportal"], &["liferay:liferay_portal"], 3),
    ("Craft CMS", &["craftcms"], &["craftcms:craft_cms"], 3),
    ("Concrete CMS", &["concrete5", "concretecms"], &["concretecms:concrete_cms"], 3),
    ("Nextcloud", &[], &["nextcloud:nextcloud_server"], 3),
    ("ownCloud", &[], &["owncloud:owncloud"], 3),
    ("vBulletin", &[], &["vbulletin:vbulletin"], 3),
    ("phpBB", &[], &["phpbb:phpbb"], 3),
    ("Discourse", &[], &["discourse:discourse"], 3),
    ("Jira", &["atlassianjira"], &["atlassian:jira", "atlassian:jira_server", "atlassian:jira_data_center"], 3),
    ("Confluence", &["atlassianconfluence"], &["atlassian:confluence_server", "atlassian:confluence_data_center", "atlassian:confluence"], 3),
    ("Bitbucket", &["atlassianbitbucket"], &["atlassian:bitbucket"], 3),
    ("Bamboo", &["atlassianbamboo"], &["atlassian:bamboo"], 3),
    ("Jenkins", &[], &["jenkins:jenkins"], 2),
    ("GitLab", &[], &["gitlab:gitlab"], 3),
    ("Gitea", &[], &["gitea:gitea"], 3),
    ("Gogs", &[], &["gogs:gogs"], 3),
    ("SonarQube", &[], &["sonarsource:sonarqube"], 2),
    ("Nexus Repository", &["nexus", "sonatypenexus"], &["sonatype:nexus_repository_manager"], 3),
    ("Artifactory", &["jfrogartifactory"], &["jfrog:artifactory"], 3),
    ("TeamCity", &[], &["jetbrains:teamcity"], 2),
    ("Grafana", &[], &["grafana:grafana"], 3),
    ("Kibana", &[], &["elastic:kibana", "elasticsearch:kibana"], 3),
    ("Elasticsearch", &[], &["elastic:elasticsearch", "elasticsearch:elasticsearch"], 3),
    ("Prometheus", &[], &["prometheus:prometheus"], 3),
    ("Apache Solr", &["solr"], &["apache:solr"], 3),
    ("Apache CouchDB", &["couchdb"], &["apache:couchdb"], 3),
    ("Apache ActiveMQ", &["activemq"], &["apache:activemq"], 3),
    ("RabbitMQ", &[], &["vmware:rabbitmq", "pivotal_software:rabbitmq"], 3),
    ("InfluxDB", &[], &["influxdata:influxdb"], 3),
    ("Zabbix", &[], &["zabbix:zabbix"], 3),
    ("Cacti", &[], &["cacti:cacti"], 3),
    ("phpMyAdmin", &[], &["phpmyadmin:phpmyadmin"], 3),
    ("Adminer", &[], &["adminer:adminer"], 3),
    ("Roundcube", &["roundcubewebmail"], &["roundcube:webmail"], 3),
    ("Microsoft Exchange", &["exchange", "exchangeserver"], &["microsoft:exchange_server"], 4),
    ("Microsoft SharePoint", &["sharepoint"], &["microsoft:sharepoint_server", "microsoft:sharepoint_foundation"], 4),
    ("Telerik UI for ASP.NET AJAX", &["telerikwebui"], &["progress:telerik_ui_for_asp.net_ajax", "telerik:ui_for_asp.net_ajax"], 3),
    ("Keycloak", &[], &["redhat:keycloak", "keycloak:keycloak"], 3),
    ("MinIO", &[], &["minio:minio"], 1),
    ("Matomo", &["piwik"], &["matomo:matomo"], 3),
    ("Webmin", &["miniserv"], &["webmin:webmin"], 2),
    ("Redmine", &[], &["redmine:redmine"], 3),
    ("Mattermost", &[], &["mattermost:mattermost_server"], 3),
    ("Apache Airflow", &["airflow"], &["apache:airflow"], 3),
    ("Swagger UI", &["swaggerui", "swaggeruidist"], &["smartbear:swagger-ui", "smartbear:swagger_ui", "smartbear:swagger-ui-dist"], 3),
    // scripts in the page
    ("jQuery", &["jqueryslim", "jqueryjs", "jqueryjavascriptlibrary"], &["jquery:jquery"], 3),
    ("jQuery UI", &["jqueryui", "jqueryuicustom"], &["jqueryui:jquery_ui"], 3),
    ("jQuery Validation", &["jqueryvalidate", "jqueryvalidation", "jqueryvalidationplugin"], &["jqueryvalidation:jquery_validation"], 3),
    ("AngularJS", &["angularjs", "angular1"], &["angularjs:angular.js", "angularjs:angularjs"], 3),
    ("Angular", &["angularcore"], &["angular:angular"], 3),
    ("Bootstrap", &["twitterbootstrap", "bootstrapbundle", "bootstrapjs"], &["getbootstrap:bootstrap"], 3),
    ("Lodash", &["lodashjs", "lodashcore"], &["lodash:lodash"], 3),
    ("Moment.js", &["moment", "momentjs", "momentwithlocales"], &["momentjs:moment"], 3),
    ("Handlebars", &["handlebarsjs", "handlebarsruntime"], &["handlebarsjs:handlebars", "handlebars.js_project:handlebars.js"], 3),
    ("DOMPurify", &["purify"], &["cure53:dompurify"], 3),
    ("Vue.js", &["vue", "vuejs"], &["vuejs:vue", "vue:vue"], 3),
    ("React", &["reactdom"], &["facebook:react"], 3),
    ("Axios", &[], &["axios:axios"], 3),
    ("CKEditor", &["ckeditor4"], &["ckeditor:ckeditor"], 3),
    ("TinyMCE", &[], &["tiny:tinymce", "tinymce:tinymce"], 3),
    ("PDF.js", &["pdfjs", "pdfjsdist"], &["mozilla:pdf.js"], 3),
    ("DataTables", &["jquerydatatables", "datatablesnet"], &["datatables:datatables.net"], 3),
    ("Select2", &[], &["select2:select2"], 3),
    ("Underscore.js", &["underscore", "underscorejs"], &["underscorejs:underscore"], 3),
    ("Backbone.js", &["backbone", "backbonejs"], &["backbone_project:backbone"], 3),
    ("Knockout", &["knockoutjs", "knockoutjavascriptlibrary"], &["knockoutjs:knockout"], 3),
    ("Highcharts", &["highchartsjs"], &["highcharts:highcharts"], 3),
    ("Socket.IO", &["socketio"], &["socket:socket.io"], 3),
    ("RequireJS", &["requirejs"], &["jrburke:requirejs"], 3),
    ("Prototype", &["prototypejs"], &["prototypejs:prototype"], 3),
    ("Dojo", &["dojotoolkit"], &["linuxfoundation:dojo", "dojotoolkit:dojo"], 3),
    ("Ember.js", &["ember"], &["emberjs:ember.js"], 3),
    ("Summernote", &[], &["summernote:summernote"], 3),
    ("Froala Editor", &["froalaeditor"], &["froala:froala_editor"], 3),
    ("Video.js", &["videojs"], &["videojs:video.js"], 3),
    ("Plupload", &[], &["tiny:plupload", "plupload:plupload"], 3),
    ("jPlayer", &["jqueryjplayer"], &["happyworm:jplayer"], 3),
    ("Mustache.js", &["mustache", "mustachejs"], &["mustache.js_project:mustache.js"], 3),
    ("Quill", &["quilljs"], &["slab:quill"], 3),
];

/// Tokens that look like `name/1.2` but say nothing about a product.
const NOISE: &[&str] = &[
    "http", "https", "mozilla", "applewebkit", "khtml", "gecko", "chrome", "safari", "edge", "firefox", "tls", "tlsv", "ssl", "sslv", "dav", "apachecoyote", "microsofthttpapi", "servlet", "jsp", "java", "xml", "html",
    "css", "xhtml", "wcag", "utf", "iso", "rfc", "oauth", "openid", "json", "jsonrpc", "soap", "wsdl", "svg", "http2", "unicode", "ipv", "windows", "windowsnt", "android", "ios", "macosx", "linux", "level", "step", "section", "page",
    "figure", "table", "chapter", "openapi", "swagger", "ecmascript", "es", "gplv", "gpl", "lgpl", "apachelicense", "mpl", "license", "from", "above", "price", "total", "usd", "eur", "ron", "version", "ver", "release", "build", "creativecommons",
];

fn known(name: &str) -> Option<&'static Known> {
    static M: OnceLock<std::collections::HashMap<String, &'static Known>> = OnceLock::new();
    let m = M.get_or_init(|| KNOWN.iter().flat_map(|k| std::iter::once(norm(k.0)).chain(k.1.iter().map(|a| a.to_string())).map(move |n| (n, k))).collect());
    let n = norm(name);
    m.get(&n).or_else(|| m.get(n.strip_prefix("the").unwrap_or(&n))).copied()
}

/// A version with fewer numbers than the product uses ("Apache/2.4"): what it is exactly stays open.
pub fn is_partial(name: &str, version: &str) -> bool {
    let n = version.split(['-', '+', '~', '_', ' ']).next().unwrap_or("").split('.').filter(|p| p.starts_with(|c: char| c.is_ascii_digit())).count();
    n < known(name).map(|k| k.3).unwrap_or(2)
}

/// "7.4.3-4ubuntu2.18" → ("7.4.3", true)
fn upstream(v: &str) -> (String, bool) {
    let v = v.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let low = v.to_ascii_lowercase();
    if ["ubuntu", "deb", "dfsg", ".el", ".fc", "amzn", "+b", "~"].iter().any(|k| low.contains(k)) {
        if let Some(i) = v.find(['-', '+', '~']) {
            return (v[..i].to_string(), true);
        }
    }
    // Jetty's "9.4.43.v20210629"
    if let Some(i) = low.find(".v20") {
        return (v[..i].to_string(), false);
    }
    (v.to_string(), false)
}

fn is_distro(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    ["ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "amazon", "suse", "oracle linux", "almalinux", "rocky", "raspbian"].iter().any(|d| l.contains(d))
}

fn short(s: &str) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= MAX_TEXT { s } else { s.chars().take(MAX_TEXT).collect::<String>() + "…" }
}

struct Out {
    host: String,
    list: Vec<Sight>,
    loose: usize,
}

impl Out {
    fn push(&mut self, mut s: Sight) {
        let (v, d) = upstream(&s.version);
        s.version = v;
        s.distro |= d;
        if !s.version.starts_with(|c: char| c.is_ascii_digit()) || s.version.len() > 40 {
            return;
        }
        s.host = self.host.clone();
        s.text = short(&s.text);
        let same = |x: &Sight| x.name == s.name && x.version == s.version && x.eco == s.eco;
        if !self.list.iter().any(same) {
            self.list.push(s);
        }
    }

    /// A name and a version: a known product, a package of `eco`, or a string for the AI.
    fn name(&mut self, name: &str, version: &str, place: &str, text: &str, eco: &'static str) -> bool {
        let name = name.trim().trim_matches(['-', '_', ',', '.', ':']);
        if let Some(k) = known(name) {
            self.push(Sight { name: k.0.into(), version: version.into(), keys: k.2.iter().map(|x| x.to_string()).collect(), place: place.into(), text: text.into(), ..Default::default() });
            return true;
        }
        if NOISE.contains(&norm(name).as_str()) || name.len() < 2 {
            return true;
        }
        if eco.is_empty() {
            if self.loose >= MAX_LOOSE {
                return false;
            }
            self.loose += 1;
        }
        self.push(Sight { name: name.into(), version: version.into(), eco, place: place.into(), text: text.into(), ..Default::default() });
        false
    }
}

macro_rules! re {
    ($s:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($s).unwrap())
    }};
}

// ---------------------------------------------------------------------------- headers

const BANNER_HEADERS: &[&str] = &["server", "x-powered-by", "x-generator", "x-powered-cms", "via", "x-server", "x-backend-server", "x-application", "x-engine", "liferay-portal", "x-served-by-version"];
const VERSION_HEADERS: &[(&str, &str)] = &[
    ("x-aspnet-version", "ASP.NET"),
    ("x-jenkins", "Jenkins"),
    ("x-hudson", ""),
    ("x-owa-version", "Microsoft Exchange"),
    ("microsoftsharepointteamservices", "Microsoft SharePoint"),
    ("x-influxdb-version", "InfluxDB"),
    ("kbn-version", "Kibana"),
    ("x-gitea-version", "Gitea"),
    ("x-grafana-version", "Grafana"),
    ("x-couchdb-version", "Apache CouchDB"),
];

fn title(h: &str) -> String {
    h.split('-').map(|w| w[..1.min(w.len())].to_uppercase() + &w[1.min(w.len())..]).collect::<Vec<_>>().join("-")
}

fn headers(p: &Page, out: &mut Out) {
    for (k, v) in p.headers {
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if v.is_empty() || v.len() > 1000 {
            continue;
        }
        let place = format!("{} header", title(&k));
        let line = format!("{}: {v}", title(&k));
        if let Some((_, name)) = VERSION_HEADERS.iter().find(|x| x.0 == k) {
            if !name.is_empty() {
                out.name(name, v.split(['(', ' ', ';', ':']).next().unwrap_or(v), &place, &line, "");
            }
            continue;
        }
        if !BANNER_HEADERS.contains(&k.as_str()) {
            // X-Something-Version: 4.2.1
            if k.contains("version") && !k.contains("api") && re!(r"^v?\d+(\.\d+)+[\w.\-]*$").is_match(v) {
                let name = k.trim_start_matches("x-").replace("version", "").replace('-', " ");
                out.name(&name, v.trim_start_matches('v'), &place, &line, "");
            }
            continue;
        }
        let distro = is_distro(v);
        let from = out.list.len();
        // Jetty(9.4.43.v20210629)
        for c in re!(r"([A-Za-z][\w. ]*?)\(v?(\d+\.\d+[\w.\-]*)\)").captures_iter(v) {
            out.name(&c[1], &c[2], &place, &line, "");
        }
        let mut slash = false;
        for c in re!(r"([A-Za-z][\w.+\-!]*)/v?(\d[\w.\-~+]*)").captures_iter(v) {
            slash = true;
            out.name(&c[1], &c[2], &place, &line, "");
        }
        if !slash {
            for c in re!(r"([A-Za-z][\w.+!]*(?:[ \-][A-Za-z][\w.+!]*){0,4}) v?(\d[\w.\-~+]*)").captures_iter(v) {
                out.name(&c[1], &c[2], &place, &line, "");
            }
        }
        for s in &mut out.list[from..] {
            s.distro |= distro;
        }
    }
}

// ---------------------------------------------------------------------------- bodies

/// (text that must be there, pattern around it with the version in group 1, product, place)
type Rule = (&'static str, &'static str, &'static str, &'static str);
const ERR: &str = "error page";
const BAN: &str = "script banner";
const PG: &str = "page";

const RULES: &[Rule] = &[
    ("<center>nginx/", r"<center>nginx/(\d[\w.]*)", "nginx", ERR),
    ("<center>openresty/", r"<center>openresty/(\d[\w.]*)", "OpenResty", ERR),
    ("Apache Tomcat", r"Apache Tomcat(?:/| Version )(\d[\w.\-]*)", "Apache Tomcat", ERR),
    ("PHP Version", r"PHP Version (?:</?[^>]{1,40}>\s*)*(\d+\.\d+\.\d+[\w.\-+~]*)", "PHP", "phpinfo page"),
    ("X-Powered-By: PHP/", r"PHP/(\d+\.\d+[\w.\-+~]*)", "PHP", PG),
    ("ASP.NET Version:", r"ASP\.NET Version:(\d[\d.]*)", "ASP.NET", ERR),
    (".NET Framework Version:", r"\.NET Framework Version:(\d[\d.]*)", ".NET Framework", ERR),
    ("Django Version:", r"Django Version:\s*(?:</?[^>]{1,40}>\s*)*(\d+\.\d+[\w.]*)", "Django", ERR),
    ("Python Version:", r"Python Version:\s*(?:</?[^>]{1,40}>\s*)*(\d+\.\d+[\w.]*)", "Python", ERR),
    ("Jetty://", r"Jetty://\s*(?:</a>)?\s*(\d[\w.\-]*)", "Eclipse Jetty", ERR),
    ("WebLogic Server Version", r"WebLogic Server Version:?\s*(\d[\d.]*)", "Oracle WebLogic", PG),
    ("Laravel v", r"Laravel v(\d[\w.\-]*)", "Laravel", PG),
    ("Rails ", r"Rails (?:version )?v?(\d+\.\d+\.\d+[\w.]*)", "Ruby on Rails", ERR),
    ("Telerik.Web.UI, Version=", r"Telerik\.Web\.UI, Version=(\d{4}\.\d+\.\d+(?:\.\d+)?)", "Telerik UI for ASP.NET AJAX", PG),
    ("Werkzeug/", r"Werkzeug/(\d[\w.\-]*)", "Werkzeug", ERR),
    ("/owa/auth/", r"/owa/auth/(\d+\.\d+\.\d+(?:\.\d+)?)/", "Microsoft Exchange", PG),
    ("data-name=\"jira\"", r#"data-name="jira"[^>]*data-version="(\d[\d.]*)"#, "Jira", PG),
    ("PMA_VERSION", r#"PMA_VERSION:\s*["'](\d[\w.\-]*)"#, "phpMyAdmin", PG),
    ("Adminer</a>", r#"Adminer</a>\s*<span class="version">(\d[\w.\-]*)"#, "Adminer", PG),
    ("Zabbix ", r"Zabbix (\d+\.\d+\.\d+[\w]*)", "Zabbix", PG),
    ("vBulletin", r"vBulletin[^\d<]{0,20}(\d+\.\d+\.\d+)", "vBulletin", PG),
    ("TeamCity", r"(?:TeamCity|Version</span>)[^<\d]{0,40}(\d{4}\.\d+(?:\.\d+)?) \(build", "TeamCity", PG),
    // scripts
    ("jQuery v", r"jQuery v(\d+\.\d+[\w.\-]*)", "jQuery", BAN),
    ("jQuery JavaScript Library v", r"jQuery JavaScript Library v(\d+\.\d+[\w.\-]*)", "jQuery", BAN),
    ("jQuery UI", r"jQuery UI (?:- |CSS Framework )?v?(\d+\.\d+\.\d+[\w.\-]*)", "jQuery UI", BAN),
    ("jQuery Validation Plugin", r"jQuery Validation Plugin (?:- )?v?(\d+\.\d+\.\d+)", "jQuery Validation", BAN),
    ("AngularJS v", r"AngularJS v(\d+\.\d+[\w.\-]*)", "AngularJS", BAN),
    ("ng-version=\"", r#"ng-version="(\d+\.\d+[\w.\-]*)""#, "Angular", PG),
    ("Bootstrap v", r"Bootstrap v(\d+\.\d+[\w.\-]*)", "Bootstrap", BAN),
    ("//! moment.js", r"//! version ?: (\d+\.\d+[\w.\-]*)", "Moment.js", BAN),
    ("andlebars v", r"(?i)andlebars v(\d+\.\d+[\w.\-]*)", "Handlebars", BAN),
    ("DOMPurify ", r"DOMPurify (\d+\.\d+\.\d+)", "DOMPurify", BAN),
    ("Vue.js v", r"Vue\.js v(\d+\.\d+[\w.\-]*)", "Vue.js", BAN),
    ("React v", r"React v(\d+\.\d+\.\d+)", "React", BAN),
    ("axios v", r"(?i)axios v(\d+\.\d+[\w.\-]*)", "Axios", BAN),
    ("TinyMCE version ", r"TinyMCE version (\d+\.\d+[\w.\-]*)", "TinyMCE", BAN),
    ("CKEDITOR", r#"version:\s*["'](4\.\d+[\d.]*)["']"#, "CKEditor", BAN),
    ("pdfjsVersion", r#"pdfjsVersion\s*=\s*["'](\d+\.\d+[\w.\-]*)"#, "PDF.js", BAN),
    ("DataTables ", r"DataTables (\d+\.\d+\.\d+)", "DataTables", BAN),
    ("Select2 ", r"Select2 (\d+\.\d+\.\d+[\w.\-]*)", "Select2", BAN),
    ("Underscore.js ", r"Underscore\.js (\d+\.\d+\.\d+)", "Underscore.js", BAN),
    ("Backbone.js ", r"Backbone\.js (\d+\.\d+\.\d+)", "Backbone.js", BAN),
    ("Knockout JavaScript library v", r"Knockout JavaScript library v(\d+\.\d+[\w.\-]*)", "Knockout", BAN),
    ("Highcharts JS v", r"Highcharts JS v(\d+\.\d+[\w.\-]*)", "Highcharts", BAN),
    ("Socket.IO v", r"Socket\.IO v(\d+\.\d+[\w.\-]*)", "Socket.IO", BAN),
    ("RequireJS ", r"RequireJS (\d+\.\d+\.\d+)", "RequireJS", BAN),
    ("Prototype JavaScript framework", r"Prototype JavaScript framework, version (\d+\.\d+[\w.\-]*)", "Prototype", BAN),
    ("window.next", r#"window\.next\s*=\s*\{\s*version:\s*["'](\d+\.\d+[\w.\-]*)"#, "Next.js", BAN),
    ("Video.js ", r"Video\.js (\d+\.\d+\.\d+)", "Video.js", BAN),
    ("Summernote v", r"Summernote v(\d+\.\d+[\w.\-]*)", "Summernote", BAN),
];

/// (both texts must be in the body, pattern over the whole body, product, place)
const WIDE: &[(&str, &str, &str, &str, &str)] = &[
    ("You Know, for Search", "\"number\"", r#""number"\s*:\s*"(\d[\w.\-]*)""#, "Elasticsearch", "JSON answer"),
    ("\"couchdb\"", "\"Welcome\"", r#""version"\s*:\s*"(\d[\w.\-]*)""#, "Apache CouchDB", "JSON answer"),
    ("grafanaBootData", "buildInfo", r#""version"\s*:\s*"(\d+\.\d+\.\d+[\w.\-]*)""#, "Grafana", PG),
    ("kbn-injected-metadata", "version", r"&quot;version&quot;:&quot;(\d+\.\d+\.\d+)", "Kibana", PG),
    ("ajs-version-number", "onfluence", r#"name="ajs-version-number"\s+content="(\d[\d.]*)""#, "Confluence", PG),
    ("odash", "VERSION", r#"VERSION\s*=\s*["'](4\.\d+\.\d+)["']"#, "Lodash", BAN),
    // minified files that lost their banner
    ("DOMPurify", ".removed", r#"\.version\s*=\s*["'](\d+\.\d+\.\d+)["']\s*[,;]\s*\w+\.removed\s*="#, "DOMPurify", BAN),
    (".moment=", "momentProperties", r#"\.version\s*=\s*["'](2\.\d+\.\d+)["']"#, "Moment.js", BAN),
    ("pdfjs-dist", ".build", r#"\.version\s*=\s*["'](\d+\.\d+\.\d+)["']\s*[,;]\s*\w+\.build\s*="#, "PDF.js", BAN),
    ("tinymce", "minorVersion", r#"majorVersion:\s*["'](\d+)["'],\s*minorVersion:\s*["'](\d+[\d.]*)["']"#, "TinyMCE", BAN),
];

/// "requires at least jQuery v1.9.1", "Based on Underscore.js 1.8.3": named, but not what runs here.
fn only_mentioned(b: &str, at: usize) -> bool {
    re!(r"(?i)(?:requires?|at least|based on|compatible with|tested with|supports?|works with|less than|newer than|older than|depends on|inspired by|ported from|fork of|lodash\.com/license \|)[\s:*]*(?:the )?[a-z]?$").is_match(around(b, at, 40, 0))
}

fn rules() -> &'static Vec<(memchr::memmem::Finder<'static>, Regex, &'static Rule)> {
    static R: OnceLock<Vec<(memchr::memmem::Finder<'static>, Regex, &'static Rule)>> = OnceLock::new();
    R.get_or_init(|| RULES.iter().map(|r| (memchr::memmem::Finder::new(r.0), Regex::new(r.1).unwrap(), r)).collect())
}

fn wide() -> &'static Vec<Regex> {
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    R.get_or_init(|| WIDE.iter().map(|r| Regex::new(r.2).unwrap()).collect())
}

/// `n` bytes before and after `at`, on character borders.
fn around(s: &str, at: usize, before: usize, after: usize) -> &str {
    let mut a = at.saturating_sub(before);
    let mut b = (at + after).min(s.len());
    while !s.is_char_boundary(a) {
        a -= 1;
    }
    while !s.is_char_boundary(b) {
        b += 1;
    }
    &s[a..b]
}

fn body(p: &Page, out: &mut Out) {
    let b = p.body;
    for (find, re, r) in rules() {
        // a library's text may be mentioned before its real banner
        for at in find.find_iter(b.as_bytes()).take(4) {
            if only_mentioned(b, at) {
                continue;
            }
            if let Some(c) = re.captures(around(b, at, 0, 400)) {
                out.name(r.2, &c[1], r.3, &c[0], "");
                break;
            }
        }
    }
    for (r, re) in WIDE.iter().zip(wide()) {
        if b.contains(r.0) && b.contains(r.1) {
            if let Some(c) = re.captures(b) {
                let v = c.get(2).map(|m| format!("{}.{}", &c[1], m.as_str())).unwrap_or_else(|| c[1].to_string());
                out.name(r.3, &v, r.4, &c[0], "");
            }
        }
    }
    // "<address>Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4 Server at …"
    if let Some(at) = b.find("<address>") {
        let line = around(b, at + 9, 0, 300);
        let line = line.split("</address>").next().unwrap_or(line);
        if let Some(sig) = line.split(" Server at ").next().filter(|_| line.contains(" Server at ")) {
            let from = out.list.len();
            for c in re!(r"([A-Za-z][\w.+\-]*)/v?(\d[\w.\-~+]*)").captures_iter(sig) {
                out.name(&c[1], &c[2], ERR, line, "");
            }
            let d = is_distro(sig);
            out.list[from..].iter_mut().for_each(|s| s.distro |= d);
        }
    }
}

fn is_wp(b: &str) -> bool {
    b.contains("/wp-content/") || b.contains("/wp-includes/")
}

fn generators(p: &Page, out: &mut Out) {
    for m in re!(r#"(?is)<meta\s[^>]{0,300}>"#).find_iter(p.body).take(120) {
        let tag = m.as_str();
        if !tag.to_ascii_lowercase().contains("generator") {
            continue;
        }
        let Some(c) = re!(r#"(?is)content\s*=\s*["']([^"']{3,200})"#).captures(tag) else { continue };
        let v = c[1].trim_start_matches("Powered by ").to_string();
        if let Some(c) = re!(r"^([A-Za-z][^\d;(<>]{1,60}?)[ \-:]+(?:ver:?|version|v)?\s*(\d[\w.\-]*)").captures(&v) {
            let eco = if is_wp(p.body) { "wordpress" } else { "" };
            out.name(c[1].trim_end_matches(['-', ' ']), &c[2], "generator tag", &v, eco);
        }
    }
}

// ---------------------------------------------------------------------------- asset URLs

fn asset(url: &str, core: &mut Vec<String>, plugins: &mut Vec<(String, String, String)>, out: &mut Out) {
    let q = url.find('?').map(|i| &url[i..]).unwrap_or("");
    let path = &url[..url.len() - q.len()];
    let ver = re!(r"[?&;](?:ver|v|version)=v?(\d+(?:\.\d+)+[\w.\-]*)").captures(q).map(|c| c[1].to_string());
    if let Some(c) = re!(r"/wp-content/(plugins|themes)/([\w.\-]+)/").captures(path) {
        if let Some(v) = ver {
            plugins.push((c[2].to_string(), v, url.to_string()));
        }
        return;
    }
    if path.contains("/wp-includes/") {
        let Some(v) = ver else { return };
        if let Some(c) = re!(r"/wp-includes/js/(jquery/jquery-migrate|jquery/jquery|underscore|backbone|moment)(?:\.min)?\.js$").captures(path) {
            let name = c[1].rsplit('/').next().unwrap_or("").to_string();
            out.name(&name, &v, "script address", url, "node.js");
        } else if re!(r"/wp-includes/(?:css/dist/|css/|js/dist/|js/wp-|blocks/)").is_match(path) {
            core.push(v);
        }
        return;
    }
    if path.ends_with("/misc/drupal.js") {
        if let Some(v) = ver {
            out.name("Drupal", &v, "script address", url, "");
        }
        return;
    }
    // CDNs name the package: /ajax/libs/jquery/3.4.1/…, /npm/bootstrap@4.3.1/…, unpkg.com/vue@2.6.0/…
    let cdn = re!(r"(?:/ajax/libs/|/npm/|unpkg\.com/|esm\.sh/|/webjars/)((?:@[\w.\-]+/)?[\w.\-]+)[@/]v?(\d+\.\d+[\w.\-]*)(?:/|$)");
    if let Some(c) = cdn.captures(path) {
        out.name(&c[1], &c[2], "script address", url, "node.js");
        return;
    }
    let mut guess = |name: &str, v: &str, place: &str| {
        let from = out.list.len();
        out.name(name, v, place, url, "node.js");
        out.list[from..].iter_mut().filter(|s| s.keys.is_empty()).for_each(|s| s.guess = true);
    };
    let file = path.rsplit('/').next().unwrap_or("");
    if let Some(c) = re!(r"^([A-Za-z][A-Za-z\d]*(?:[.\-_][A-Za-z][A-Za-z\d]*)*)[.\-_@]v?(\d+\.\d+(?:\.\d+)*(?:-[a-z]+[\d.]*)?)(?:[.\-](?:min|slim|pack|bundle|prod|umd|custom))*\.(?:js|css|mjs)$").captures(file) {
        return guess(&c[1], &c[2], "file name");
    }
    if let Some(c) = re!(r"/([A-Za-z][\w.\-]{1,40})/v?(\d+\.\d+\.\d+)/[^?]*\.(?:js|css|mjs)$").captures(path) {
        return guess(&c[1], &c[2], "script address");
    }
    if let (Some(v), Some(c)) = (ver, re!(r"^([A-Za-z][\w.\-]*?)(?:[.\-](?:min|slim|bundle))*\.js$").captures(file)) {
        // ?v= is often the site's own number: only for scripts we know, and marked as unsure
        if v.matches('.').count() == 2 && known(&c[1]).is_some() {
            let from = out.list.len();
            out.name(&c[1], &v, "script address", url, "");
            out.list[from..].iter_mut().for_each(|s| s.weak = true);
        }
    }
}

fn assets(p: &Page, out: &mut Out) {
    let (mut core, mut plugins) = (Vec::new(), Vec::new());
    for c in re!(r#"(?i)(?:src|href)\s*=\s*["']([^"'\s<>]{4,400})["']"#).captures_iter(p.body).take(MAX_URLS) {
        asset(&c[1].replace("&amp;", "&").replace("&#038;", "&"), &mut core, &mut plugins, out);
    }
    if let Some(v) = core.first() {
        out.name("WordPress", v, "script address", &format!("/wp-includes/…?ver={v}"), "");
    }
    let wp: HashSet<String> = core.into_iter().chain(out.list.iter().filter(|s| s.name == "WordPress").map(|s| s.version.clone())).collect();
    let mut done: HashSet<String> = HashSet::new();
    for (slug, v, _) in &plugins {
        if !done.insert(slug.clone()) {
            continue;
        }
        // several numbers for one plugin: the one used most is its own; WordPress adds its own
        // version where a plugin gives none
        let mut count: Vec<(&str, usize)> = Vec::new();
        for (_, x, _) in plugins.iter().filter(|x| x.0 == *slug && !wp.contains(&x.1)) {
            match count.iter_mut().find(|c| c.0 == x) {
                Some(c) => c.1 += 1,
                None => count.push((x, 1)),
            }
        }
        let Some(best) = count.iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| crate::cvedb::compare(a.0, b.0))) else { continue };
        let url = plugins.iter().find(|x| x.0 == *slug && x.1 == best.0).map(|x| x.2.clone()).unwrap_or_default();
        out.push(Sight { name: slug.clone(), version: best.0.to_string(), eco: "wordpress", place: "?ver= in an address".into(), text: url, weak: best.0 == v && plugins.iter().filter(|x| x.0 == *slug).count() == 1, ..Default::default() });
    }
}

// ---------------------------------------------------------------------------- files with versions in them

fn packages(v: &serde_json::Value, key: &str) -> Vec<(String, String)> {
    v.get(key).and_then(|d| d.as_object()).map(|o| o.iter().filter_map(|(k, v)| v.as_str().or_else(|| v.get("version").and_then(|x| x.as_str())).map(|s| (k.clone(), s.to_string()))).collect()).unwrap_or_default()
}

fn files(p: &Page, out: &mut Out) {
    let path = p.path.split('?').next().unwrap_or("");
    let file = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    if let Some(c) = re!(r"/wp-content/(?:plugins|themes)/([\w.\-]+)/readme\.txt$").captures(path) {
        if let Some(v) = re!(r"(?i)stable tag:\s*(\d[\w.\-]*)").captures(p.body) {
            out.push(Sight { name: c[1].into(), version: v[1].into(), eco: "wordpress", place: "readme.txt".into(), text: v[0].into(), ..Default::default() });
        }
    }
    if file == "joomla.xml" || path.ends_with("/language/en-GB/en-GB.xml") {
        if let Some(v) = re!(r"<version>(\d+\.\d+\.\d+)</version>").captures(p.body) {
            out.name("Joomla", &v[1], "joomla.xml", &v[0], "");
        }
    }
    if file == "changelog.txt" {
        if let Some(v) = re!(r"(?m)^Drupal (\d+\.\d+[\w.\-]*),").captures(p.body) {
            out.name("Drupal", &v[1], "CHANGELOG.txt", &v[0], "");
        }
    }
    if path.ends_with("/api/server/version") && p.body.len() < 40 {
        out.name("SonarQube", p.body.trim(), "JSON answer", p.body, "");
    }
    if matches!(file.as_str(), "package.json" | "package-lock.json" | "composer.lock" | "composer.json") {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(p.body) else { return };
        let exact = file.contains("lock");
        let mut list: Vec<(String, String)> = Vec::new();
        let eco = if file.starts_with("composer") { "php" } else { "node.js" };
        if file == "composer.lock" {
            for x in v["packages"].as_array().into_iter().flatten() {
                if let (Some(n), Some(ver)) = (x["name"].as_str(), x["version"].as_str()) {
                    list.push((n.into(), ver.into()));
                }
            }
        } else if eco == "node.js" {
            list.extend(packages(&v, "dependencies"));
            list.extend(packages(&v, "packages").into_iter().filter_map(|(k, x)| k.rsplit_once("node_modules/").map(|n| (n.1.to_string(), x))));
        } else {
            list.extend(packages(&v, "require"));
        }
        for (n, ver) in list.into_iter().take(600) {
            // "^4.17.15": at least this version
            let ver = ver.trim_start_matches(['^', '~', '>', '=', ' ', 'v']).split([' ', '|', ',']).next().unwrap_or("").to_string();
            let text = format!("{n}: {ver}");
            let from = out.list.len();
            out.name(&n, &ver, &file, &text, eco);
            out.list[from..].iter_mut().for_each(|s| s.weak = !exact);
        }
    }
}

// ---------------------------------------------------------------------------- anything else with a version

fn loose(p: &Page, html: bool, out: &mut Out) {
    let v = r"(\d+\.\d+(?:\.\d+)*[\w\-]*)";
    // "/*! Some Plugin v1.2.3", " * Some Plugin - 1.2.3"
    static B: OnceLock<Regex> = OnceLock::new();
    let banner = B.get_or_init(|| Regex::new(&format!(r"/\*[!*]?[\s*]*(?:@license |@preserve )?([A-Za-z][\w.\-]*(?: [A-Za-z][\w.\-]*){{0,4}}?)[,:]?(?: - | )(?:v|ver\.? |[Vv]ersion:? )?{v}")).unwrap());
    for c in banner.captures_iter(p.body).take(40) {
        if re!(r"(?i)^(?:requires?|based on|compatible|supports?|depends|inspired|ported|fork)\b").is_match(&c[1]) {
            continue;
        }
        out.name(&c[1], &c[2], BAN, &c[0], "");
    }
    if html {
        static T: OnceLock<Regex> = OnceLock::new();
        let text = T.get_or_init(|| Regex::new(&format!(r"([A-Z][A-Za-z\d.&+'\-]*(?: [A-Z\d][A-Za-z\d.&+'\-]*){{0,4}}?),?(?:</?[a-z][^>]{{0,80}}>|\s|[/:(])+(?:v|V|ver\.? |[Vv]ersion:? |[Rr]elease |[Bb]uild )?{v}\b")).unwrap());
        // scripts and styles are not what a visitor reads
        let plain = re!(r"(?is)<(?:script|style)\b.*?</(?:script|style)>").replace_all(around(p.body, 0, 0, 300_000), " ").into_owned();
        for m in re!(r"(?i)powered by|version|\bver\b|running|built with|\bv\d").find_iter(&plain).take(60) {
            let near = around(&plain, m.start(), 60, 120);
            for c in text.captures_iter(near) {
                let n = c[1].trim_start_matches("Powered by ").trim_start_matches("Version ").trim();
                out.name(n, &c[2], "page text", &re!(r"<[^>]{0,200}>").replace_all(&c[0], " "), "");
            }
        }
    } else if p.body.trim_start().starts_with('{') && p.body.len() < 200_000 {
        // {"name":"…","version":"…"}
        let name = re!(r#""(?:name|app|application|appName|product|productName|service|serverName|title)"\s*:\s*"([^"]{2,60})""#).captures(p.body);
        let ver = re!(r#""(?:version|appVersion|productVersion|serverVersion|buildVersion)"\s*:\s*"v?(\d+\.\d+[\w.\-]*)""#).captures(p.body);
        if let (Some(n), Some(v)) = (name, ver) {
            out.name(&n[1], &v[1], "JSON answer", &format!("{} … {}", &n[0], &v[0]), "");
        }
    }
}

/// Servers that only deliver other people's scripts: what they serve belongs to the page using it.
fn is_cdn(host: &str) -> bool {
    ["cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com", "maxcdn.bootstrapcdn.com", "stackpath.bootstrapcdn.com", "netdna.bootstrapcdn.com", "ajax.aspnetcdn.com", "esm.sh", "cdn.datatables.net", "cdn.ckeditor.com", "cdn.tiny.cloud", "code.angularjs.org"].contains(&host)
}

fn host_of(url: &str) -> Option<String> {
    let r = url.split_once("://")?.1;
    let h = r.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let h = if h.starts_with('[') { h.split(']').next()?.trim_start_matches('[') } else { h.split(':').next()? };
    (!h.is_empty()).then(|| h.to_ascii_lowercase())
}

pub fn read(p: &Page) -> Vec<Sight> {
    let cdn = is_cdn(p.host);
    let owner = if cdn { p.referer.and_then(host_of).unwrap_or_else(|| p.host.to_string()) } else { p.host.to_string() };
    let mut out = Out { host: owner, list: Vec::new(), loose: 0 };
    let ctype = p.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.to_ascii_lowercase()).unwrap_or_default();
    if !cdn {
        headers(p, &mut out);
    }
    if ["image/", "font/", "audio/", "video/", "application/pdf", "application/zip", "octet-stream"].iter().any(|t| ctype.contains(t)) || p.body.is_empty() {
        return out.list;
    }
    let html = ctype.contains("html") || (ctype.is_empty() && p.body.trim_start().starts_with('<'));
    // the address of a script itself
    let own = format!("//{}{}", p.host, p.path);
    asset(&own, &mut Vec::new(), &mut Vec::new(), &mut out);
    body(p, &mut out);
    if html {
        generators(p, &mut out);
        assets(p, &mut out);
    }
    files(p, &mut out);
    loose(p, html, &mut out);
    out.list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn see(path: &str, headers: &[(&str, &str)], body: &str) -> Vec<Sight> {
        let h: Vec<(String, String)> = headers.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        read(&Page { host: "shop.example", path, referer: Some("https://shop.example:8443/x"), headers: &h, body })
    }
    fn find<'a>(l: &'a [Sight], name: &str) -> &'a Sight {
        l.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("{name} not in {l:#?}"))
    }

    #[test]
    fn headers_with_versions() {
        let l = see("/", &[("Server", "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f mod_wsgi/4.6.8"), ("X-Powered-By", "PHP/7.4.3-4ubuntu2.18"), ("X-AspNet-Version", "4.0.30319"), ("Date", "Mon, 1 Jan 2026 10:00:00 GMT")], "");
        let a = find(&l, "Apache HTTP Server");
        assert_eq!((a.version.as_str(), a.distro, a.place.as_str()), ("2.4.41", true, "Server header"));
        assert_eq!(find(&l, "OpenSSL").version, "1.1.1f");
        assert_eq!(find(&l, "mod_wsgi").version, "4.6.8");
        let p = find(&l, "PHP");
        assert_eq!((p.version.as_str(), p.distro), ("7.4.3", true));
        assert_eq!(find(&l, "ASP.NET").version, "4.0.30319");
        assert_eq!(l.len(), 5);
        let l = see("/", &[("Server", "Jetty(9.4.43.v20210629)"), ("X-Generator", "Drupal 9 (https://www.drupal.org)"), ("Via", "1.1 cache (squid/4.10), 1.1 varnish (Varnish/6.0)"), ("X-Acme-Portal-Version", "5.2.1"), ("X-Api-Version", "2.0")], "");
        assert_eq!(find(&l, "Eclipse Jetty").version, "9.4.43");
        assert!(is_partial("Drupal", &find(&l, "Drupal").version));
        assert_eq!(find(&l, "Squid").version, "4.10");
        let x = l.iter().find(|s| s.name.contains("acme")).unwrap();
        assert!(x.keys.is_empty() && x.eco.is_empty() && x.version == "5.2.1");
        assert!(see("/", &[("Server", "Apache-Coyote/1.1"), ("Server", "cloudflare")], "").is_empty());
    }

    #[test]
    fn libraries_only_mentioned_do_not_count() {
        let l = see("/a.js", &[], r#"/*! Bootstrap v4.3.1 */throw new Error("Bootstrap's JavaScript requires at least jQuery v1.9.1 but less than v4.0.0")"#);
        assert_eq!((l.len(), find(&l, "Bootstrap").version.as_str()), (1, "4.3.1"));
        let l = see("/b.js", &[], "/**\n * @license\n * Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE\n */;var a='4.17.15';lodash.VERSION=\"4.17.15\"");
        assert_eq!((l.len(), find(&l, "Lodash").version.as_str()), (1, "4.17.15"));
        let l = see("/c.js", &[], "/**\n * Based on Underscore.js 1.8.3 <http://underscorejs.org/LICENSE>\n */");
        assert!(l.is_empty(), "{l:?}");
    }

    #[test]
    fn minified_libraries_without_a_banner() {
        let v = |b: &str, n: &str| find(&see("/a.js", &[], b), n).version.clone();
        assert_eq!(v(r#"e.DOMPurify=t();u.version="2.0.7",u.removed=[]"#, "DOMPurify"), "2.0.7");
        assert_eq!(v(r#"e.moment=t();momentProperties;c.version="2.24.0",e=bt"#, "Moment.js"), "2.24.0");
        assert_eq!(v(r#"define("pdfjs-dist/build/pdf");n={version:"2.5.7"};t.version="2.0.550",t.build="76""#, "PDF.js"), "2.0.550");
        assert_eq!(v(r#"tinymce={majorVersion:"5",minorVersion:"0.1"}"#, "TinyMCE"), "5.0.1");
        assert_eq!(v("/**!\n\n @license\n handlebars v4.0.11\n", "Handlebars"), "4.0.11");
    }

    #[test]
    fn error_pages_and_banners() {
        let html = [("Content-Type", "text/html")];
        let l = see("/x", &html, "<hr><address>Apache/2.4.49 (Unix) PHP/8.0.1 Server at shop.example Port 80</address>");
        assert_eq!(find(&l, "Apache HTTP Server").version, "2.4.49");
        assert_eq!(find(&l, "PHP").version, "8.0.1");
        assert_eq!(find(&see("/x", &html, "<center>nginx/1.18.0</center>"), "nginx").version, "1.18.0");
        assert_eq!(find(&see("/x", &html, "<h3>Apache Tomcat/9.0.30</h3>"), "Apache Tomcat").version, "9.0.30");
        let js = [("Content-Type", "application/javascript")];
        let l = see("/app.js", &js, "/*! jQuery v3.4.1 | (c) JS Foundation */ x;\n/*! jQuery UI - v1.12.1 - 2016 */\n/*!\n * Acme Grid v7.2.0\n */ var a='lodash';t.VERSION='4.17.15';//! moment.js\n//! version : 2.24.0\n");
        assert_eq!(find(&l, "jQuery").version, "3.4.1");
        assert_eq!(find(&l, "jQuery UI").version, "1.12.1");
        assert_eq!(find(&l, "Lodash").version, "4.17.15");
        assert_eq!(find(&l, "Moment.js").version, "2.24.0");
        let g = find(&l, "Acme Grid");
        assert!(g.keys.is_empty() && g.version == "7.2.0");
    }

    #[test]
    fn wordpress_plugins_and_script_addresses() {
        let l = see(
            "/",
            &[("Content-Type", "text/html; charset=utf-8")],
            r#"<meta name="generator" content="WordPress 6.1" /><meta name="generator" content="Powered by Slider Revolution 6.5.8 - responsive" />
            <link href='https://shop.example/wp-includes/css/dist/block-library/style.min.css?ver=6.1'>
            <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.1"></script>
            <script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1"></script>
            <link href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.3.1">
            <script src="/wp-content/plugins/quiet/a.js?ver=6.1"></script>
            <script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.24.0/moment.min.js"></script>
            <script src="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js"></script>
            <script src="/js/handlebars-4.0.11.min.js"></script><script src="/static/acme/main-1.2.3.js"></script>"#,
        );
        assert_eq!(find(&l, "WordPress").version, "6.1");
        assert_eq!(find(&l, "jQuery").version, "3.6.1");
        let p = find(&l, "contact-form-7");
        assert_eq!((p.version.as_str(), p.eco, p.weak), ("5.3.1", "wordpress", false));
        assert!(!l.iter().any(|s| s.name == "quiet"), "WordPress put its own version there");
        assert_eq!(find(&l, "Slider Revolution").version, "6.5.8");
        assert_eq!(find(&l, "Moment.js").version, "2.24.0");
        assert_eq!(find(&l, "Bootstrap").version, "4.3.1");
        assert_eq!(find(&l, "Handlebars").version, "4.0.11");
        assert!(find(&l, "main").guess);
    }

    #[test]
    fn cdn_scripts_belong_to_the_page_and_package_files_are_read() {
        let l = read(&Page { host: "code.jquery.com", path: "/jquery-1.12.4.min.js", referer: Some("https://shop.example/"), headers: &[("Server".into(), "nginx/1.18.0".into())], body: "/*! jQuery v1.12.4 */" });
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].host.as_str(), l[0].name.as_str(), l[0].version.as_str()), ("shop.example", "jQuery", "1.12.4"));
        let l = see("/package.json", &[("Content-Type", "application/json")], r#"{"name":"acme-shop","version":"1.0.0","dependencies":{"lodash":"^4.17.15","left-pad":"1.3.0"}}"#);
        assert!(find(&l, "Lodash").weak);
        assert_eq!(find(&l, "left-pad").eco, "node.js");
        let l = see("/composer.lock", &[], r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"6.5.2"}]}"#);
        assert_eq!((find(&l, "guzzlehttp/guzzle").eco, find(&l, "guzzlehttp/guzzle").weak), ("php", false));
    }

    #[test]
    fn plain_text_with_versions() {
        let l = see("/", &[("Content-Type", "text/html")], "<p>Powered by <a href='x'>Acme Portal</a> version 3.2.1</p><p>TLS 1.2, price 12.50</p><script>Foo v9.9.9</script>");
        let s = find(&l, "Acme Portal");
        assert_eq!((s.version.as_str(), s.place.as_str()), ("3.2.1", "page text"));
        assert_eq!(l.len(), 1, "{l:#?}");
        let l = see("/info", &[("Content-Type", "application/json")], r#"{"app":{"name":"billing-core","version":"2.7.1"}}"#);
        assert_eq!(find(&l, "billing-core").version, "2.7.1");
    }

    #[test]
    fn every_known_product_is_in_the_built_in_list() {
        let miss: Vec<&str> = KNOWN.iter().flat_map(|k| k.2).filter(|k| !crate::cvedb::ALWAYS.contains(k)).copied().collect();
        assert!(miss.is_empty(), "{miss:?}");
    }
}
