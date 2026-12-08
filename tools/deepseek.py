#!/usr/bin/env python3
"""
deepseek.py — Délégation de "grosses tâches" vers l'API DeepSeek.

Claude Code pilote (découpe la tâche, prépare le prompt + fichiers, revoit la sortie) ;
DeepSeek exécute la charge lourde (analyse de longs fichiers, reverse, génération, etc.).

Aucune dépendance externe (stdlib uniquement : urllib).
La clé API est lue depuis la variable d'environnement DEEPSEEK_API_KEY — JAMAIS en dur ici
(le dépôt a un remote public : aucun secret ne doit être écrit dans un fichier suivi).

Exemples
--------
  # Prompt simple
  python tools/deepseek.py "Explique le rôle du registre 0x40020034 d'un contrôleur NFC"

  # Joindre un ou plusieurs fichiers (disasm, hex dump, code) comme contexte
  python tools/deepseek.py -f REVERSE_NOTES.md -f disasm.txt "Résume la logique de framing NFC-A"

  # Modèle de raisonnement + sortie dans un fichier
  python tools/deepseek.py -m deepseek-reasoner -o analyse.md -f fw_payload.hex \
      "Repère toute routine ressemblant à un moteur Crypto-1 et explique"

  # Prompt depuis un fichier
  python tools/deepseek.py --prompt-file tache.txt

Variables d'environnement
-------------------------
  DEEPSEEK_API_KEY   (requise)  ta clé API
  DEEPSEEK_MODEL     (option)   modèle par défaut (sinon deepseek-chat)
  DEEPSEEK_BASE_URL  (option)   base URL (sinon https://api.deepseek.com)
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

# Forcer l'UTF-8 en sortie : la console Windows peut utiliser un codepage
# (cp1252/gbk/...) incapable d'encoder les accents -> UnicodeEncodeError.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

DEFAULT_BASE_URL = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
DEFAULT_MODEL = os.environ.get("DEEPSEEK_MODEL", "deepseek-chat")
MAX_FILE_WARN = 400_000  # ~400 Ko : au-delà on prévient (contexte / coût)


def eprint(*a, **k):
    print(*a, file=sys.stderr, **k)


def read_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = fh.read()
    except OSError as e:
        eprint(f"[deepseek] Impossible de lire le fichier '{path}': {e}")
        sys.exit(2)
    if len(data) > MAX_FILE_WARN:
        eprint(f"[deepseek] ATTENTION: '{path}' fait {len(data):,} caractères "
               f"(> {MAX_FILE_WARN:,}). Contexte long / coût élevé possible.")
    return data


def build_messages(args):
    messages = []
    if args.system:
        messages.append({"role": "system", "content": args.system})

    parts = []
    for path in args.file or []:
        content = read_file(path)
        base = os.path.basename(path)
        parts.append(f"===== FICHIER: {base} =====\n{content}\n===== FIN {base} =====")

    if args.prompt_file:
        parts.append(read_file(args.prompt_file))
    if args.prompt:
        parts.append(args.prompt)

    if not parts:
        eprint("[deepseek] Rien à envoyer : fournis un prompt, --file ou --prompt-file.")
        sys.exit(2)

    messages.append({"role": "user", "content": "\n\n".join(parts)})
    return messages


def call_api(args, messages):
    api_key = os.environ.get("DEEPSEEK_API_KEY")
    if not api_key:
        eprint("[deepseek] DEEPSEEK_API_KEY introuvable dans l'environnement.")
        eprint("  PowerShell (session courante) : $env:DEEPSEEK_API_KEY = 'sk-...'")
        eprint("  PowerShell (persistant)       : setx DEEPSEEK_API_KEY \"sk-...\"  (rouvrir le shell)")
        sys.exit(3)

    payload = {
        "model": args.model,
        "messages": messages,
        "stream": False,
        "temperature": args.temperature,
    }
    if args.max_tokens:
        payload["max_tokens"] = args.max_tokens

    url = args.base_url.rstrip("/") + "/chat/completions"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    eprint(f"[deepseek] → {args.model} via {url} ({len(messages)} message(s))")
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        eprint(f"[deepseek] HTTP {e.code}: {detail}")
        sys.exit(4)
    except urllib.error.URLError as e:
        eprint(f"[deepseek] Erreur réseau: {e.reason}")
        sys.exit(4)

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        eprint("[deepseek] Réponse non-JSON:")
        eprint(body[:2000])
        sys.exit(4)
    return data


def main():
    p = argparse.ArgumentParser(
        prog="deepseek",
        description="Délègue une tâche à l'API DeepSeek (clé via DEEPSEEK_API_KEY).",
    )
    p.add_argument("prompt", nargs="?", help="Le prompt (texte). Optionnel si --prompt-file/--file.")
    p.add_argument("-f", "--file", action="append", metavar="PATH",
                   help="Fichier à joindre comme contexte (répétable).")
    p.add_argument("--prompt-file", metavar="PATH", help="Lire le prompt depuis un fichier.")
    p.add_argument("-s", "--system", metavar="TXT", help="Prompt système.")
    p.add_argument("-m", "--model", default=DEFAULT_MODEL,
                   help=f"Modèle (défaut: {DEFAULT_MODEL}). Ex: deepseek-chat, deepseek-reasoner.")
    p.add_argument("-o", "--out", metavar="PATH", help="Écrire la réponse dans ce fichier.")
    p.add_argument("--temperature", type=float, default=0.3, help="Température (défaut 0.3).")
    p.add_argument("--max-tokens", type=int, default=0, help="Limite de tokens de sortie (0 = défaut API).")
    p.add_argument("--timeout", type=int, default=300, help="Timeout réseau en secondes (défaut 300).")
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Base URL (défaut: {DEFAULT_BASE_URL}).")
    p.add_argument("--show-reasoning", action="store_true",
                   help="Afficher aussi le raisonnement (modèle deepseek-reasoner).")
    args = p.parse_args()

    messages = build_messages(args)
    data = call_api(args, messages)

    try:
        choice = data["choices"][0]["message"]
        answer = choice.get("content", "") or ""
        reasoning = choice.get("reasoning_content") or ""
    except (KeyError, IndexError):
        eprint("[deepseek] Format de réponse inattendu:")
        eprint(json.dumps(data, indent=2)[:2000])
        sys.exit(4)

    usage = data.get("usage", {})
    if usage:
        eprint(f"[deepseek] tokens: prompt={usage.get('prompt_tokens','?')} "
               f"completion={usage.get('completion_tokens','?')} "
               f"total={usage.get('total_tokens','?')}")

    if args.show_reasoning and reasoning:
        eprint("\n----- RAISONNEMENT -----")
        eprint(reasoning)
        eprint("----- FIN RAISONNEMENT -----\n")

    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(answer)
            eprint(f"[deepseek] Réponse écrite dans {args.out}")
        except OSError as e:
            eprint(f"[deepseek] Impossible d'écrire '{args.out}': {e}")
            sys.exit(2)
    else:
        print(answer)


if __name__ == "__main__":
    main()
