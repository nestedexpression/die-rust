/* Test-only bridge to the vendored, pinned libyara. Never linked into Rust.
   The Python driver supplies only local .yar files and inert data fixtures. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif
#include <yara.h>

static int warnings = 0;
static int root_count;
static int window_mode;
static int loaded[128];
static char** root_names;

/* XYara's namespace map retains the latest successfully added root. */
static const char* source_name(const char* ns) {
    for (int i = root_count - 1; i >= 0; --i) {
        if (!loaded[i]) continue;
        const char* name = root_names[i];
        size_t length = strcspn(name, ".");
        if (length == strlen(ns) && !strncmp(name, ns, length)) return name;
    }
    return "";
}
static void diag(int level, const char* file, int line, const YR_RULE* rule,
                 const char* message, void* user) {
    (void)rule; (void)user;
    if (window_mode) {
        fprintf(stderr, "D\t%s\t%s\t%d\t%s\n",
            level == YARA_ERROR_LEVEL_WARNING ? "warning" : "error",
            file ? file : "", line, message ? message : "");
        if (level == YARA_ERROR_LEVEL_WARNING) warnings++;
        return;
    }
    if (level == YARA_ERROR_LEVEL_WARNING) { warnings++; return; }
    fprintf(stderr, "%s:%d: %s\n", file ? file : "(source)", line, message);
}

static void quote(const char* value) {
    const unsigned char* p=(const unsigned char*)(value ? value : "");
    putchar('"');
    while (*p) {
        if (*p=='\\' || *p=='"') { putchar('\\'); putchar(*p); }
        else if (*p<32) printf("\\u%04x", (unsigned)*p);
        else putchar(*p);
        ++p;
    }
    putchar('"');
}
static void declaration(YR_RULE* rule) {
    printf("{\"namespace\":"); quote(rule->ns ? rule->ns->name : "");
    printf(",\"source_file\":"); quote(source_name(rule->ns ? rule->ns->name : ""));
    printf(",\"id\":"); quote(rule->identifier);
    printf(",\"tags\":[");
    const char* tag=NULL;
    int first=1;
    yr_rule_tags_foreach(rule, tag) {
        if (!first) putchar(',');
        first=0; quote(tag);
    }
    printf("],\"metadata\":[");
    YR_META* meta=NULL;
    first=1;
    yr_rule_metas_foreach(rule, meta) {
        if (!first) putchar(',');
        first=0; putchar('['); quote(meta->identifier); putchar(',');
        if (meta->type==META_TYPE_STRING) quote(meta->string);
        else if (meta->type==META_TYPE_BOOLEAN) fputs(meta->integer ? "true" : "false",stdout);
        else printf("%" PRId64, (int64_t)meta->integer);
        putchar(']');
    }
    putchar(']');
}
typedef struct { int first; int callbacks; int errors; } Status;
static int callback(YR_SCAN_CONTEXT* ctx, int message, void* payload, void* user) {
    Status* status = (Status*)user;
    if (message==CALLBACK_MSG_TOO_MANY_MATCHES) { status->errors++; return CALLBACK_CONTINUE; }
    if (message==CALLBACK_MSG_RULE_NOT_MATCHING) { status->callbacks++; return CALLBACK_CONTINUE; }
    if (message!=CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    status->callbacks++;
    if (!status->first) putchar(',');
    status->first=0;
    YR_RULE* rule=(YR_RULE*)payload;
    declaration(rule);
    printf(",\"patterns\":[");
    int first=1;
    YR_STRING* string=NULL;
    YR_MATCH* hit=NULL;
    yr_rule_strings_foreach(rule, string) {
        yr_string_matches_foreach(ctx, string, hit) {
            if (!first) putchar(',');
            first=0; printf("{\"id\":"); quote(string->identifier);
            printf(",\"offset\":%" PRId64 ",\"length\":%d}", (int64_t)hit->offset, (int)hit->match_length);
        }
    }
    printf("],\"patterns_truncated\":false}");
    return CALLBACK_CONTINUE;
}

int main(int argc, char** argv) {
    if (argc < 4) return 2;
    /* XYara release only: reproduce its directory loop on verified, inert,
       pinned stock inputs. Never use continuation in the normal test path,
       for individual files, or with library assertions enabled. */
#ifdef NDEBUG
    if (argc >= 5 && !strcmp(argv[1], "--window")) {
        window_mode = 1; argv++; argc--;
        if (strcmp(argv[1], "8") || strcmp(argv[2], "DiE_BasicHeuristics_by_DosX.yar")
            || argc < 11 || strcmp(argv[3], "DiE_EnhancedHeuristics_by_DosX.yar")) return 2;
    }
#endif
#ifdef _WIN32
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
#endif
    int n = atoi(argv[1]);
    if (n <= 0 || n > 128 || argc < n+3) return 2;
    root_count = n;
    root_names = argv + 2;
    YR_COMPILER* compiler=NULL;
    YR_RULES* rules=NULL;
    if (yr_initialize()!=ERROR_SUCCESS || yr_compiler_create(&compiler)!=ERROR_SUCCESS) return 3;
    yr_compiler_set_callback(compiler,diag,NULL);
    for (int i=2;i<n+2;i++) {
        char ns[512];
        const char* file=argv[i];
        if (strchr(file,'/') || strchr(file,'\\') || strchr(file,':') || strlen(file)>=sizeof ns) return 4;
        strcpy(ns,file);
        char* dot=strchr(ns,'.');
        if (dot) *dot=0;
        FILE* input=fopen(file,"r");
        if (!input) { perror(file); return 5; }
        int errors=yr_compiler_add_file(compiler,input,ns,file);
        fclose(input);
        if (window_mode) fprintf(stderr, "F\t%s\t%d\n", file, errors);
        loaded[i-2] = !errors;
        if (errors && !window_mode) return 6;
    }
    if (yr_compiler_get_rules(compiler,&rules)!=ERROR_SUCCESS || !rules) return 7;
    if (window_mode) {
        fprintf(stderr, "T\t%d\t%d\n", (int)rules->num_rules, warnings);
        YR_RULE* rule;
        const char* ns = "";
        int cnt = 0;
        yr_rules_foreach(rules, rule) {
            if (strcmp(ns,rule->ns->name)) {
                if(cnt) fprintf(stderr,"N\t%s\t%d\n",ns,cnt);
                cnt=0; ns=rule->ns->name;
            }
            cnt++;
            if (!strcmp(ns,"DiE_EnhancedHeuristics_by_DosX"))
                fprintf(stderr, "R\t%s\n", rule->identifier);
        }
        if(cnt) fprintf(stderr,"N\t%s\t%d\n",ns,cnt);
    }
    yr_compiler_destroy(compiler);
    printf("{\"version\":\"%s\",\"rules\":%d,\"warnings\":%d,", YR_VERSION,(int)rules->num_rules,warnings);
    if (window_mode) {
        printf("\"declarations\":[");
        YR_RULE* rule;
        int first = 1;
        yr_rules_foreach(rules, rule) {
            if (!first) putchar(',');
            first=0;
            declaration(rule);
            printf(",\"private\":%s,\"global\":%s,\"pattern_names\":[",
                RULE_IS_PRIVATE(rule) ? "true" : "false",
                RULE_IS_GLOBAL(rule) ? "true" : "false");
            int start=1;
            YR_STRING* pattern;
            yr_rule_strings_foreach(rule, pattern) {
                if (pattern->chained_to || STRING_IS_PRIVATE(pattern)) continue;
                if (!start) putchar(',');
                start=0;
                quote(pattern->identifier);
            }
            printf("]}");
        }
        printf("],");
    }
    printf("\"scans\":[");
    for (int i=n+2;i<argc;i++) {
        if (i!=n+2) putchar(',');
        const char* name=argv[i];
        if (strchr(name,'/') || strchr(name,'\\') || strchr(name,':')) return 8;
        FILE* data=fopen(name,"rb");
        if (!data) { perror(name); return 9; }
        Status st={1,0,0};
        printf("{\"fixture\":"); quote(name); printf(",\"matches\":[");
#ifdef _WIN32
        HANDLE handle = (HANDLE)_get_osfhandle(_fileno(data));
#else
        int handle = fileno(data);
#endif
        int result=yr_rules_scan_fd(rules,handle, SCAN_FLAGS_REPORT_RULES_MATCHING |
            SCAN_FLAGS_REPORT_RULES_NOT_MATCHING, callback,&st,0);
        fclose(data);
        printf("],\"status\":%d,\"callbacks\":%d,\"too_many_matches\":%d}",result,st.callbacks,st.errors);
        if (result != ERROR_SUCCESS || st.errors) { fprintf(stderr,"incomplete scan %s: %d\n",name,result); return 10; }
    }
    printf("]}\n");
    yr_rules_destroy(rules);
    yr_finalize();
    return 0;
}
