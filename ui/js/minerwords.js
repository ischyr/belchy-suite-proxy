// Candidate names for hidden-parameter discovery (Param Miner style). The page adds names learned
// from the target (form fields, JS identifiers, JSON keys, names used elsewhere on the host) and,
// optionally, a list from the Wordlists library.

const P = `
debug debug_mode debugging dbg test testing test_mode dev devel development developer verbose trace tracing log logging
profile profiler profiling explain show_errors show_debug display_errors error errors stacktrace stack internal internal_only
admin is_admin isadmin administrator superuser super su root role roles user_role usertype user_type access access_level level
privilege privileges permission permissions perm perms group groups scope scopes grant is_staff staff moderator owner is_owner
mode view display show hide hidden visible preview draft beta alpha feature features feature_flag flags flag experiment variant
enable enabled disable disabled on off toggle switch active inactive status state type kind category cat class tier plan
id uid user user_id userid username login account account_id accountid customer customer_id member member_id profile_id
email mail phone mobile name first_name last_name firstname lastname full_name nickname handle alias
org org_id organization organisation tenant tenant_id company company_id team team_id workspace project project_id app app_id
key api_key apikey api secret token access_token auth auth_token authorization session session_id sid sessid jwt bearer
password pass passwd pwd new_password old_password confirm confirm_password otp code verification_code pin mfa 2fa totp
nonce state csrf csrf_token xsrf _token authenticity_token signature sig hmac hash checksum
redirect redirect_uri redirect_url redirecturl redir return return_to return_url returnurl returnto next next_url continue
url uri link href goto go to target dest destination forward forward_url callback callback_url cb success_url failure_url
cancel_url back back_url ref referer referrer origin source src from domain host hostname site server endpoint proxy service
file filename file_name path filepath dir directory folder doc document page_name template tpl theme skin layout style css
include inc require load read download upload attachment image img avatar photo picture media asset resource res lang language
locale l10n i18n country region currency tz timezone format output out ext extension content_type contenttype accept charset
encoding render renderer engine parser
json jsonp xml html text raw pretty indent minify compress gzip cache nocache no_cache cachebust cb_ refresh reload force
q query search s keyword keywords term terms filter filters where sort sort_by sortby order order_by orderby dir direction
asc desc group_by fields field select columns column cols include_fields exclude expand embed with relations populate depth
limit offset page page_size pagesize per_page perpage count size max min start end from_date to_date since until after before
cursor next_token page_token skip take top first last range interval period date time timestamp ts year month day
action act cmd command exec execute run do op operation method func function call task job process handler module plugin
controller route path_info endpoint_name
data payload body content message msg text_body note notes comment comments description desc title subject summary value val
item item_id product product_id sku price amount total qty quantity discount coupon promo voucher tax shipping fee cost
order_id cart cart_id basket invoice invoice_id payment payment_id transaction transaction_id txn ref_id reference
version v ver api_version apiversion build release revision rev env environment stage
id_token client_id client_secret grant_type response_type response_mode audience aud iss sub prompt login_hint
remember remember_me rememberme keep_logged persistent autologin
email_confirmed verified is_verified approved is_approved active_flag is_active enabled_flag locked is_locked banned blocked
balance credit credits points score rank rating limit_override quota
url_path base base_url baseurl root_url webroot prefix suffix namespace ns
xpath xquery sql dbquery db database table schema collection index model entity object obj resource_type
callback_function jsonp_callback fn func_name event events hook webhook notify notification subscribe unsubscribe
share shared public private visibility acl owner_id author author_id created_by updated_by assignee
lang_code locale_code ui ui_mode theme_mode dark color
mobile_app platform device os client client_version app_version sdk agent user_agent ua
ip ip_address remote_addr real_ip forwarded_for x_forwarded_for
tracking utm_source utm_medium utm_campaign campaign aff affiliate partner referral ref_code invite invite_code
captcha recaptcha g-recaptcha-response hcaptcha bypass skip_captcha no_captcha
wsdl soap rest graphql operationName variables query_name
export import backup restore dump report print pdf csv xls xlsx zip
step stage_id wizard flow return_step
key_id kid alg algorithm
`;

export const PARAM_NAMES = [...new Set(P.split(/\s+/).filter(Boolean))];

/** Header candidates: [name, value template] — {c} becomes a unique canary. */
export const HEADER_NAMES = [
  ['X-Forwarded-Host', '{c}.belchy.example'], ['X-Host', '{c}.belchy.example'], ['X-Forwarded-Server', '{c}.belchy.example'],
  ['X-Original-Host', '{c}.belchy.example'], ['X-HTTP-Host-Override', '{c}.belchy.example'], ['X-Host-Override', '{c}.belchy.example'],
  ['Forwarded', 'host={c}.belchy.example'], ['X-Forwarded-Proto', 'http'], ['X-Forwarded-Scheme', 'http'], ['X-Forwarded-Ssl', 'off'],
  ['X-Forwarded-Port', '4443'], ['X-Forwarded-Prefix', '/{c}'], ['X-Original-URL', '/{c}'], ['X-Rewrite-URL', '/{c}'],
  ['X-Original-Uri', '/{c}'], ['X-Override-URL', '/{c}'], ['X-Envoy-Original-Path', '/{c}'], ['X-Invoke-Path', '/{c}'],
  ['X-Forwarded-For', '127.0.0.1'], ['X-Real-IP', '127.0.0.1'], ['X-Client-IP', '127.0.0.1'], ['True-Client-IP', '127.0.0.1'],
  ['X-Originating-IP', '127.0.0.1'], ['X-Remote-IP', '127.0.0.1'], ['X-Remote-Addr', '127.0.0.1'], ['CF-Connecting-IP', '127.0.0.1'],
  ['Fastly-Client-IP', '127.0.0.1'], ['X-Cluster-Client-IP', '127.0.0.1'], ['X-ProxyUser-Ip', '127.0.0.1'], ['Client-IP', '127.0.0.1'],
  ['X-Custom-IP-Authorization', '127.0.0.1'], ['X-HTTP-Method-Override', 'PUT'], ['X-HTTP-Method', 'PUT'], ['X-Method-Override', 'PUT'],
  ['X-Debug', '1'], ['Debug', '1'], ['X-Debug-Mode', '1'], ['X-Dev', '1'], ['X-Test', '1'], ['X-Admin', '1'], ['X-Internal', '1'],
  ['X-Beta', '1'], ['X-Preview', '1'], ['X-Staging', '1'], ['X-Env', 'dev'], ['X-Environment', 'dev'],
  ['X-Api-Version', '2'], ['Api-Version', '2'], ['X-Version', '2'], ['Accept-Version', '2'],
  ['X-Requested-With', 'XMLHttpRequest'], ['X-Wap-Profile', 'http://{c}.belchy.example/x.xml'],
  ['Referer', 'https://{c}.belchy.example/'], ['Origin', 'https://{c}.belchy.example'],
  ['X-Api-Key', '{c}'], ['X-Auth-Token', '{c}'], ['X-Access-Token', '{c}'], ['X-User-Id', '1'], ['X-User', 'admin'],
  ['X-Username', 'admin'], ['X-Role', 'admin'], ['X-Forwarded-User', 'admin'], ['X-Remote-User', 'admin'], ['Remote-User', 'admin'],
  ['X-Auth-User', 'admin'], ['X-Tenant', '{c}'], ['X-Tenant-Id', '{c}'], ['X-Account-Id', '1'], ['X-Org-Id', '1'],
  ['X-Correlation-Id', '{c}'], ['X-Request-Id', '{c}'], ['X-Trace-Id', '{c}'],
  ['X-Middleware-Subrequest', 'middleware:middleware:middleware:middleware:middleware'], ['X-Nextjs-Data', '1'],
  ['X-Cache-Debug', '1'], ['Fastly-Debug', '1'], ['Pragma', 'akamai-x-get-cache-key, akamai-x-cache-on'], ['X-Cache-Key', '{c}'],
  ['Accept-Language', '{c}'], ['X-Language', '{c}'], ['X-Locale', '{c}'], ['X-Country', '{c}'], ['X-Device', 'mobile'],
  ['X-Mobile', '1'], ['X-Platform', '{c}'], ['X-Client', '{c}'], ['X-App-Version', '{c}'], ['X-Feature', '{c}'],
  ['X-Feature-Flags', '{c}'], ['X-Backend', '{c}'], ['X-Backend-Server', '{c}'], ['X-Server', '{c}'], ['X-Upstream', '{c}'],
  ['Max-Forwards', '0'],
];
