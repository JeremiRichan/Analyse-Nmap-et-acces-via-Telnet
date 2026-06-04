#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LINE 512
#define MAX_PORTS 1024

typedef struct {
    int    portid;
    char   protocol[8];
    char   state[16];
    char   service[32];
    char   version[64];
} Port;

typedef struct {
    Port ports[MAX_PORTS];
    int  count;
    char os_guess[128];
    int  telnet_open;
    int  telnet_no_auth;
} ScanResult;

static void trim_attr(const char *line, const char *attr, char *out, int size) {
    char key[64];
    snprintf(key, sizeof(key), "%s=\"", attr);
    const char *p = strstr(line, key);
    if (!p) { out[0] = '\0'; return; }
    p += strlen(key);
    const char *end = strchr(p, '"');
    if (!end) { out[0] = '\0'; return; }
    int len = (int)(end - p);
    if (len >= size) len = size - 1;
    strncpy(out, p, len);
    out[len] = '\0';
}

static void parse_xml(const char *path, ScanResult *res) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "Impossible d'ouvrir: %s\n", path); return; }

    char line[MAX_LINE];
    Port cur;
    int in_port = 0;
    memset(res, 0, sizeof(*res));
    memset(&cur, 0, sizeof(cur));

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "<port ") && strstr(line, "portid=")) {
            in_port = 1;
            memset(&cur, 0, sizeof(cur));
            char pid[16];
            trim_attr(line, "portid", pid, sizeof(pid));
            cur.portid = atoi(pid);
            trim_attr(line, "protocol", cur.protocol, sizeof(cur.protocol));
        }
        if (in_port && strstr(line, "<state ")) {
            trim_attr(line, "state", cur.state, sizeof(cur.state));
        }
        if (in_port && strstr(line, "<service ")) {
            trim_attr(line, "name", cur.service, sizeof(cur.service));
            trim_attr(line, "product", cur.version, sizeof(cur.version));
            char ver[32];
            trim_attr(line, "version", ver, sizeof(ver));
            if (strlen(ver) > 0) {
                strncat(cur.version, " ", sizeof(cur.version) - strlen(cur.version) - 1);
                strncat(cur.version, ver, sizeof(cur.version) - strlen(cur.version) - 1);
            }
        }
        if (in_port && strstr(line, "</port>")) {
            if (strcmp(cur.state, "open") == 0 && res->count < MAX_PORTS) {
                res->ports[res->count++] = cur;
                if (cur.portid == 23) {
                    res->telnet_open = 1;
                }
            }
            in_port = 0;
        }
        if (strstr(line, "<osmatch ")) {
            if (strlen(res->os_guess) == 0)
                trim_attr(line, "name", res->os_guess, sizeof(res->os_guess));
        }
        if (strstr(line, "telnet") && strstr(line, "No authentication")) {
            res->telnet_no_auth = 1;
        }
    }
    fclose(f);
}

static void print_separator() {
    printf("--------------------------------------------------\n");
}

static void print_ports(ScanResult *res) {
    print_separator();
    printf("  PORTS OUVERTS (%d trouves)\n", res->count);
    print_separator();
    printf("  %-8s %-10s %-16s %s\n", "PORT", "PROTOCOLE", "SERVICE", "VERSION");
    print_separator();
    for (int i = 0; i < res->count; i++) {
        Port *p = &res->ports[i];
        printf("  %-8d %-10s %-16s %s\n",
               p->portid,
               p->protocol,
               p->service[0] ? p->service : "inconnu",
               p->version[0] ? p->version : "-");
    }
}

static void print_os(ScanResult *res) {
    print_separator();
    if (strlen(res->os_guess) > 0)
        printf("  OS detecte : %s\n", res->os_guess);
    else
        printf("  OS detecte : non disponible\n");
}

static void analyze_telnet(ScanResult *res) {
    print_separator();
    printf("  ANALYSE SECURITE - PORT 23 (TELNET)\n");
    print_separator();
    if (!res->telnet_open) {
        printf("  Statut    : FERME ou FILTRE\n");
        printf("  Risque    : Faible (Telnet non expose)\n");
        print_separator();
        return;
    }
    printf("  Statut    : OUVERT\n");
    printf("  Risque    : CRITIQUE\n");
    printf("  Raison    : Telnet transmet en clair (login, mot de passe, donnees)\n");
    if (res->telnet_no_auth)
        printf("  Auth      : AUCUNE AUTHENTIFICATION DETECTEE\n");
    else
        printf("  Auth      : Authentification presente (verifier les credentials par defaut)\n");
    printf("  Action    : Desactiver Telnet, utiliser SSH (port 22) a la place\n");
    print_separator();
}

static void find_vulnerable(ScanResult *res) {
    print_separator();
    printf("  SERVICES POTENTIELLEMENT VULNERABLES\n");
    print_separator();
    const char *risky[] = {"ftp", "telnet", "smtp", "finger", "rsh", "rlogin", "rexec", NULL};
    int found = 0;
    for (int i = 0; i < res->count; i++) {
        for (int j = 0; risky[j]; j++) {
            if (strstr(res->ports[i].service, risky[j])) {
                printf("  Port %-6d %-12s -> Service non chiffre, priorite haute\n",
                       res->ports[i].portid, res->ports[i].service);
                found = 1;
            }
        }
    }
    if (!found)
        printf("  Aucun service non chiffre flagrant detecte\n");
    print_separator();
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <result.xml> [telnet]\n", argv[0]);
        return 1;
    }
    ScanResult res;
    parse_xml(argv[1], &res);

    printf("\n");
    print_separator();
    printf("  RAPPORT D'ANALYSE NMAP\n");
    print_separator();

    if (res.count == 0) {
        printf("  Aucun port ouvert trouve ou fichier vide.\n");
        print_separator();
        return 0;
    }

    print_ports(&res);
    print_os(&res);

    if (argc >= 3 && strcmp(argv[2], "telnet") == 0)
        analyze_telnet(&res);
    else if (res.telnet_open)
        analyze_telnet(&res);

    find_vulnerable(&res);
    printf("\n");
    return 0;
}
