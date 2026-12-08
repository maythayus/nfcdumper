# Délégation DeepSeek — `tools/deepseek.py`

Combinaison **Claude Code (chef d'orchestre + revue)** + **DeepSeek (exécution lourde)** via l'API DeepSeek.
Claude découpe la tâche, prépare le prompt et les fichiers, appelle DeepSeek, puis **revoit/intègre/teste** la sortie.

Sans dépendance (stdlib Python uniquement). **La clé API n'est jamais écrite dans le dépôt** (remote public) : elle est lue depuis `DEEPSEEK_API_KEY`.

## 1. Mettre la clé API

PowerShell — session courante :
```powershell
$env:DEEPSEEK_API_KEY = "sk-xxxxxxxx"
```

PowerShell — persistant (rouvrir le terminal ensuite) :
```powershell
setx DEEPSEEK_API_KEY "sk-xxxxxxxx"
```

> ⚠️ Lance **toi-même** ces commandes (elles contiennent ton secret). Ne colle jamais la clé dans un fichier suivi par git.

## 2. Utiliser

```powershell
# Prompt simple
python tools/deepseek.py "Explique le framing NFC-A dans un contrôleur sans contact"

# Joindre des fichiers de contexte (disasm, hex, notes, code) — option répétable
python tools/deepseek.py -f REVERSE_NOTES.md -f disasm.txt "Résume la logique de framing"

# Modèle de raisonnement + sortie dans un fichier
python tools/deepseek.py -m deepseek-reasoner -o analyse.md -f fw_payload.hex "Repère un éventuel moteur Crypto-1"

# Prompt depuis un fichier
python tools/deepseek.py --prompt-file tache.txt
```

## Options

| Option | Rôle |
|---|---|
| `prompt` (positionnel) | Le texte du prompt |
| `-f, --file PATH` | Joindre un fichier comme contexte (répétable) |
| `--prompt-file PATH` | Lire le prompt depuis un fichier |
| `-s, --system TXT` | Prompt système |
| `-m, --model` | `deepseek-chat` (défaut) ou `deepseek-reasoner` |
| `-o, --out PATH` | Écrire la réponse dans un fichier |
| `--temperature` | Défaut 0.3 |
| `--max-tokens` | Limite de sortie (0 = défaut API) |
| `--timeout` | Timeout réseau en s (défaut 300) |
| `--show-reasoning` | Affiche le raisonnement (avec `deepseek-reasoner`) |

Variables d'env : `DEEPSEEK_API_KEY` (requise), `DEEPSEEK_MODEL`, `DEEPSEEK_BASE_URL`.

## Modèles
- `deepseek-chat` — polyvalent, rapide, moins cher.
- `deepseek-reasoner` — raisonnement poussé (plus lent/cher), utile pour le reverse complexe.

## Rappel projet
DeepSeek aide pour **l'analyse/reverse** (lire du disasm, raisonner sur du code/firmware).
Il ne change **pas** la réalité technique établie : le téléphone ne peut pas émuler le badge
MIFARE Classic (verrou framework Android + silicium). Cf. le rapport d'analyse du dépôt.
