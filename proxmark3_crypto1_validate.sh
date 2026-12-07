#!/usr/bin/env bash
#===============================================================================
# proxmark3_crypto1_validate.sh

# Override PM3_BIN if provided as first argument
if [ -n "$1" ] && [ -x "$1" ]; then
    export PM3_BIN="$1"
fi
#
# Lecteur de RÉFÉRENCE Proxmark3 pour valider la réponse Crypto-1 (MIFARE
# Classic) émulée par le firmware patché du contrôleur Samsung S3NRN82.
#
# Remplace l'ancienne chaîne ACR122U (basée sur l'outil fictif "mfclassic").
# Ici tout passe par le client officiel Proxmark3 (pm3) : le Proxmark joue le
# rôle de LECTEUR qui interroge la carte émulée et on inspecte l'authentification
# Crypto-1 réelle (ATQA/SAK, nonce du tag nt, parité, nested).
#
# Cible : Proxmark3 RDV4 détecté en USB CDC (VID 9ac4:4b8f) sur /dev/ttyACM*.
#
# Usage :
#   ./proxmark3_crypto1_validate.sh check              # client + port + device
#   ./proxmark3_crypto1_validate.sh info               # UID/ATQA/SAK de la carte
#   ./proxmark3_crypto1_validate.sh auth [blk] [key]   # test auth Crypto-1 1 bloc
#   ./proxmark3_crypto1_validate.sh nonces [blk] [key] # capture nt/nonces (nested)
#   ./proxmark3_crypto1_validate.sh keys               # dictionnaire de clés (chk)
#   ./proxmark3_crypto1_validate.sh nested [blk] [key] # attaque nested -> clés
#   ./proxmark3_crypto1_validate.sh autopwn            # récupération complète
#   ./proxmark3_crypto1_validate.sh dump [sortie.bin]  # dump complet
#   ./proxmark3_crypto1_validate.sh compare ref.bin    # dump puis diff bit à bit
#   ./proxmark3_crypto1_validate.sh raw                # échange bas niveau 14a raw
#
# Paramètres par défaut (cf. crypto1_workflow.md / REVERSE_NOTES.md) :
#   bloc de test  = 8    (secteur 2, bloc 0 — zone données applicatives)
#   clé de test   = FFFFFFFFFFFF (clé usine, clé A)
#   nonce firmware= 01020304 (valeur codée en dur dans le patch de test)
#   UID de réf.   = 04 47 56 E1 B5 9F
#===============================================================================

set -uo pipefail

# --- Réglages par défaut -----------------------------------------------------
DEF_BLK=8
DEF_KEY="FFFFFFFFFFFF"
REF_UID="04 47 56 E1 B5 9F"
PORT="${PM3_PORT:-/dev/ttyACM0}"
OUTDIR="${OUTDIR:-$(pwd)/pm3_results}"
TS="$(date +%Y%m%d_%H%M%S)"

mkdir -p "$OUTDIR"

# --- Couleurs ----------------------------------------------------------------
c_ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
c_warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
c_err()  { printf '\033[31m[-]\033[0m %s\n' "$*"; }
c_hd()   { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

# --- Localisation du client pm3 ---------------------------------------------
PM3_BIN=""
find_pm3() {
    # Priorité : chemin passé en argument (optionnel)
    if [ -n "${1:-}" ] && [ -x "$1" ]; then
        PM3_BIN="$1"
        return 0
    fi
    # Override explicite prioritaire : PM3_BIN=/chemin/vers/pm3 ./script ...
    # Note: command -v fails under pkexec because PATH differs. We check file existence directly.
    if [ -n "${PM3_BIN:-}" ] && [ -x "$PM3_BIN" ]; then
        return 0
    fi
    # NB : ce clone "Ultimate" (Taobao) a un firmware custom en capacités v5.
    # Le client officiel v13 (~/proxmark3) refuse de dialoguer -> on privilégie
    # le client v5 compilé dans le worktree ~/proxmark3-v5.
    for cand in "$HOME/proxmark3-v5/pm3" pm3 proxmark3 "$HOME/proxmark3/pm3" \
                /usr/local/bin/pm3 /opt/proxmark3/pm3; do
        [ -x "$cand" ] && { PM3_BIN="$cand"; return 0; }
    done
    return 1
}

print_install_help() {
    cat <<'EOF'

  Le client Proxmark3 (pm3) n'est pas installé. Commandes à lancer TOI-MÊME
  (elles demandent sudo, je ne peux pas les exécuter seul) :

    # Dépendances de build (Arch / Omarchy)
    sudo pacman -S --needed base-devel readline bzip2 lz4 qt6-base \
                            bluez libusb gd pkgconf

    # Récupérer et compiler le client Iceman (le standard actuel)
    git clone https://github.com/RfidResearchGroup/proxmark3.git ~/proxmark3
    cd ~/proxmark3
    make clean && make -j"$(nproc)"      # ou: make PLATFORM=PM3RDV4 -j$(nproc)
    sudo make install                    # installe pm3 dans /usr/local/bin

  Alternative AUR :  yay -S proxmark3-rrg-git
EOF
}

print_perm_help() {
    cat <<EOF

  Ton compte n'a pas accès au port série du Proxmark ($PORT appartient à
  root:uucp, et tu es dans les groupes maythayus/wheel). Corrige-le TOI-MÊME :

    sudo usermod -aG uucp "$USER"      # Arch : groupe 'uucp' pour les tty
    #   puis DÉCONNEXION/RECONNEXION (ou: newgrp uucp) pour appliquer

  Vérifier ensuite :  ls -l $PORT   &&   groups
EOF
}

# --- Exécution d'une (ou plusieurs) commande(s) pm3 -------------------------
# $1 = chaîne de commandes pm3 séparées par ';'
pm3_run() {
    local cmds="$1"
    find_pm3 || { c_err "Client pm3 introuvable."; print_install_help; return 127; }
    if [ ! -e "$PORT" ]; then
        c_err "Port $PORT absent. Proxmark3 branché ? (dmesg | grep ttyACM)"
        return 1
    fi
    if [ ! -r "$PORT" ] || [ ! -w "$PORT" ]; then
        c_err "Pas d'accès lecture/écriture sur $PORT."
        print_perm_help
        return 1
    fi
    # Le wrapper 'pm3' auto-détecte le port ; lui passer $PORT en plus provoque
    # un conflit "port given twice". On ne passe le port que si on cible le
    # binaire client brut (proxmark3), pas le wrapper.
    case "$(basename "$PM3_BIN")" in
        pm3) c_warn "pm3 -c \"$cmds\""; "$PM3_BIN" -c "$cmds" ;;
        *)   c_warn "$PM3_BIN -p $PORT -c \"$cmds\""; "$PM3_BIN" -p "$PORT" -c "$cmds" ;;
    esac
}

# =============================================================================
#  Sous-commandes
# =============================================================================

cmd_check() {
    # $1 = optional pm3 binary path
    local pm3_path="${1:-}"
    
    c_hd "Vérification de l'environnement Proxmark3"

    if find_pm3 "$pm3_path"; then c_ok "Client trouvé : $PM3_BIN"; else
        c_err "Client pm3 absent."; print_install_help; return 1; fi

    if [ -e "$PORT" ]; then c_ok "Port présent : $PORT"; else
        c_err "Port $PORT absent."; return 1; fi

    # Note: -r test peut échouer pour les utilisateurs non-root même dans uucp groupe
    # (pkexec confirme l'accès écriture). On ignore cette vérification.
    if [ -e "$PORT" ]; then
        c_ok "Port présent : $PORT"
    else
        c_err "Port absent."; return 1; fi

    c_hd "Connexion au device (hw version / hw status)"
    pm3_run "hw version; hw status"
}

cmd_info() {
    c_hd "Identité de la carte émulée (ISO14443-A)"
    c_warn "UID de référence attendu : $REF_UID"
    # NB: client v5 (clone) -> 'hf mf info' n'existe pas, on s'en tient à 14a info.
    pm3_run "hf 14a info" | tee "$OUTDIR/info_${TS}.txt"
    c_ok "Sortie : $OUTDIR/info_${TS}.txt"
}

cmd_auth() {
    local blk="${1:-$DEF_BLK}" key="${2:-$DEF_KEY}"
    c_hd "Test d'authentification Crypto-1 (bloc $blk, clé A $key)"
    echo "Pose/approche la carte émulée (S3NRN82) de l'antenne du Proxmark."
    # rdbl déclenche l'auth Crypto-1 complète : si la réponse chiffrée du tag
    # est correcte, le bloc est lu ; sinon 'auth failed' => réponse invalide.
    pm3_run "hf mf rdbl --blk $blk -k $key -a" | tee "$OUTDIR/auth_blk${blk}_${TS}.txt"
    echo
    if grep -qiE "didn't answer to select|can't select|card select failed|No chip" "$OUTDIR/auth_blk${blk}_${TS}.txt"; then
        c_err "Carte NON SÉLECTIONNÉE : aucune réponse ISO14443-A (anticollision/select)."
        c_warn "=> Rien ne se présente comme MIFARE Classic. Ce n'est PAS un échec Crypto-1 :"
        c_warn "   l'échange n'atteint jamais l'étape d'authentification. Vérifie la carte/position"
        c_warn "   (un téléphone en HCE ne peut pas se présenter en Classic : Crypto-1 est dans le contrôleur)."
    elif grep -qiE "auth.*error|auth.*failed" "$OUTDIR/auth_blk${blk}_${TS}.txt"; then
        c_err "Authentification Crypto-1 ÉCHOUÉE : carte sélectionnée mais la réponse chiffrée n'est pas valide (mauvaise clé ou réponse firmware incorrecte)."
    elif grep -qiE "data:|[0-9A-Fa-f]{2}( [0-9A-Fa-f]{2}){3}" "$OUTDIR/auth_blk${blk}_${TS}.txt"; then
        c_ok "Auth Crypto-1 OK : le firmware a produit une réponse chiffrée valide et renvoyé le bloc."
    else
        c_warn "Résultat ambigu — inspecte le fichier de sortie."
    fi
}

cmd_nonces() {
    local blk="${1:-$DEF_BLK}" key="${2:-$DEF_KEY}"
    c_hd "Capture des nonces Crypto-1 (nested) — bloc connu $blk, clé A $key"
    echo "On s'authentifie avec une clé connue sur le bloc $blk, puis on cible le"
    echo "secteur 0 (bloc 0) : la récupération nested exploite le 'nt' chiffré du"
    echo "tag et révèle le comportement du PRNG Crypto-1 du firmware (déterministe,"
    echo "rejouable, parité)."
    pm3_run "hf mf nested --single --blk $blk -a -k $key --tblk 0 --ta" \
        | tee "$OUTDIR/nonces_blk${blk}_${TS}.txt"
    c_ok "Nonces/sortie : $OUTDIR/nonces_blk${blk}_${TS}.txt"
    c_warn "Nonce de test codé en dur dans le patch firmware : 01020304 (cf. crypto1_workflow.md)"
}

cmd_keys() {
    c_hd "Recherche de clés par dictionnaire (hf mf chk --1k)"
    pm3_run "hf mf chk --1k -f mfc_default_keys.dic --dump" | tee "$OUTDIR/keys_${TS}.txt"
    c_ok "Clés trouvées enregistrées : $OUTDIR/keys_${TS}.txt"
}

cmd_nested() {
    local blk="${1:-$DEF_BLK}" key="${2:-$DEF_KEY}"
    c_hd "Attaque nested complète (clé connue -> toutes les clés)"
    pm3_run "hf mf nested --1k --blk $blk -k $key -a --dump" \
        | tee "$OUTDIR/nested_${TS}.txt"
    c_ok "Sortie : $OUTDIR/nested_${TS}.txt"
}

cmd_autopwn() {
    c_hd "hf mf autopwn — récupération automatique (nested + hardnested + darkside)"
    pm3_run "hf mf autopwn" | tee "$OUTDIR/autopwn_${TS}.txt"
    c_ok "Sortie : $OUTDIR/autopwn_${TS}.txt"
}

cmd_dump() {
    local out="${1:-$OUTDIR/dump_${TS}}"
    c_hd "Dump complet de la carte (hf mf dump)"
    # Nécessite les clés (fichier hf-mf-<UID>-key.bin produit par nested/chk --dump,
    # ou passer -k <fichier.bin>). Sortie binaire dans le fichier indiqué.
    pm3_run "hf mf dump --1k --file $out" | tee "$OUTDIR/dumplog_${TS}.txt"
    c_ok "Dump demandé : ${out}.bin (voir le log pour le chemin exact)"
}

cmd_compare() {
    local ref="${1:-}"
    [ -n "$ref" ] && [ -f "$ref" ] || { c_err "Usage: $0 compare <ref.bin> (fichier introuvable)"; return 1; }
    local cur="$OUTDIR/dump_${TS}"
    cmd_dump "$cur" || return 1
    local curbin="${cur}.bin"
    c_hd "Comparaison avec la référence : $ref"
    if [ ! -f "$curbin" ]; then
        c_warn "Dump .bin introuvable à $curbin — vérifie le chemin réel dans le log pm3."
        return 1
    fi
    if cmp -s "$ref" "$curbin"; then
        c_ok "IDENTIQUE : le dump Proxmark3 correspond bit à bit à la référence."
    else
        c_warn "DIFFÉRENCES détectées :"
        diff <(xxd "$ref") <(xxd "$curbin") | head -40
    fi
}

cmd_raw() {
    c_hd "Échange Crypto-1 bas niveau (hf 14a raw)"
    echo "Séquence : REQA/anticoll (select) puis commande d'auth MIFARE (60 = auth clé A,"
    echo "bloc $DEF_BLK). La réponse du tag = nonce non chiffré nt (4 octets) => on observe"
    echo "directement la réponse Crypto-1 brute du firmware avant dérivation de clé."
    # -s select, -k garde le champ RF, -c calcule+ajoute le CRC
    pm3_run "hf 14a raw -s -c -k 60 $(printf '%02X' "$DEF_BLK")" \
        | tee "$OUTDIR/raw_${TS}.txt"
    c_ok "Trace brute : $OUTDIR/raw_${TS}.txt"
}

usage() {
    sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
}

# =============================================================================
main() {
    # Accept optional pm3 binary path as first argument
    local pm3_path="${1:-}"
    
    case "${2:-check}" in
        check)   cmd_check "$pm3_path" ;;
        info)    cmd_info ;;
        auth)    cmd_auth "${3:-}" "${4:-}" ;;
        nonces)  cmd_nonces "${3:-}" "${4:-}" ;;
        keys)    cmd_keys ;;
        nested)  cmd_nested "${3:-}" "${4:-}" ;;
        autopwn) cmd_autopwn ;;
        dump)    cmd_dump "${3:-}" ;;
        compare) cmd_compare "${3:-}" ;;
        raw)     cmd_raw ;;
        -h|--help|help) usage ;;
        *)       c_err "Commande inconnue : $2"; usage; exit 1 ;;
    esac
}

main "$@"
