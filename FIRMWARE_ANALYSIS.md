# Analyse statique — Firmware Samsung S3NRN82

Analyse binaire (sans Ghidra, sans flash) des fichiers firmware du projet.
Puce : **Samsung S3NRN82** (contrôleur NFC propriétaire, **pas NXP**). Cœur ARM Cortex-M (Thumb).

## 1. Inventaire des fichiers

| Fichier | Taille | Rôle |
|---|---|---|
| `sec_s3nrn82_firmware.ORIGINAL.bin` | 151 852 o | Firmware complet d'origine (en-tête + corps) |
| `sec_s3nrn82_firmware.PATCHED.bin` | 151 852 o | Firmware modifié (= `.FINAL.bin`) |
| `fw_payload.bin` | 151 500 o | Corps seul, **sans** en-tête 352 o |
| `fw_test.bin` | 151 852 o | Variante de test (1 octet changé) |
| `iskuri_header.bin` | 640 o | En-tête/bootloader de remplacement |
| `sec_s3nrn82_rfreg.ORIGINAL.bin` | 3 056 o | Table de registres RF (config analogique) |

## 2. Structure de l'en-tête (ORIGINAL)

En-tête = **352 octets (0x160)**. Vérifié : `fw_payload.bin == ORIGINAL[352:]` (le payload est exactement le corps sans en-tête).

```
0x00  "201901280532"  FF FF FF FF      -> date de build ASCII : 2019-01-28 05:32
0x10  45 00 0A 02                       -> version 45.00.0A.02  (= v45.0.10)
0x14  2C 00 00 00  (44)                 -> champ longueur/offset (u32 LE)
0x18  80 00 00 00  (128)
0x1C  2C 01 00 00  (300)
0x20  25 00 00 00  (37)
0x24  AC 00 00 00  (172)
0x28  80 00 00 00  (128)
0x2C  14 DB C8 31                        -> mot de contrôle (checksum/tag région)
0x30  7A E3 0C D9 ... 2C 5E 38 9C        -> bloc de 48 octets = empreinte stockée (hash/signature)
```

- Les champs u32 à 0x14–0x28 sont une **table d'offsets/longueurs** décrivant des régions du corps (blocs de code/données que le bootloader charge).
- Le bloc de **48 octets à 0x30** est l'empreinte vérifiée au boot (cf. §5).

## 3. Le patch ORIGINAL → PATCHED : 629 octets

- **629 octets diffèrent**, tous situés dans la plage **0x000–0x27F** (les 640 premiers octets).
- Au-delà de **0x280, les deux fichiers sont strictement identiques** (`ORIGINAL[640:] == PATCHED[640:]`).
- Conclusion exacte : **le patch remplace en bloc les 640 premiers octets par le contenu de `iskuri_header.bin`** — vérifié : `PATCHED[:640] == iskuri_header.bin` (identité parfaite, premier écart = aucun).

Autrement dit, le « patch » n'est **pas** une modification du code applicatif : c'est un **remplacement d'en-tête + stub bootloader**. Le corps du firmware (logique NFC) est inchangé.

### Contenu de `iskuri_header.bin` (= nouvel en-tête)
```
0x00  FF FF FF FF 99 00 01 02 0E FF FF FF   -> magic/version bootloader (99 00 01 02)
0x0C  21 20 00 00 00 20 00 00                -> pointeurs (stack top / reset) RAM 0x20000000
0x20  04 48 80 F3 08 88 04 48 80 47 ...       -> vecteurs ARM Thumb (ldr r0 ; msr ; blx)
0x34  00 30 00 20  C1 20 00 00  83 20 00 00   -> table de sauts / adresses
```
C'est une **table de vecteurs ARM Cortex-M + routine de démarrage** (Thumb). Le remplacement d'en-tête redirige le flot de boot — typique d'un contournement/relocalisation du chargeur d'origine.

## 4. `fw_test.bin` — variante de test

- Diffère de l'ORIGINAL par **exactement 1 octet, à l'offset 0x12** : `0A → 0B`.
- C'est l'octet **mineur de version** : `45 00 0A 02` (v45.0.10) → `45 00 0B 02` (v45.0.11).
- Le bloc d'empreinte à 0x30 **n'est pas recalculé**. Donc :
  - soit la vérification au boot ne couvre pas le champ version → le bump passe ;
  - soit c'est précisément un test pour observer le comportement du contrôle d'intégrité quand la version change sans mise à jour du hash.

## 5. Chasse au hash / checksum (réponse à « QUESTION HASH »)

- Le bloc de **48 octets à 0x30** est l'empreinte stockée :
  `7AE30CD905B186781C49C46DB7FE81BE1F0E8B5C1FE34A11A72B3B892C5E389C8B0B397279F67FCFA6AF48AE1B592483`
- Il **ne correspond à aucun SHA simple du payload** (testé SHA-1/256/384, MD5 sur `ORIGINAL[352:]`, `[0x60:]`, `[0x78:]`) :
  - `sha256(body) = 61CDA3D2…`
  - `sha384(body) = A98CCF8B…`  (≠ bloc stocké, pourtant 48 o = taille SHA-384)
- Interprétation : l'empreinte couvre une **région différente** (en-tête inclus, ou sous-ensemble défini par la table d'offsets 0x14–0x28), **ou** est une signature/digest obfusqué.
- Cohérent avec la note « **SHA + memcmp, pas de signature asymétrique** » : la vérification compare un digest à une valeur stockée (`memcmp`), sans clé publique. **Ce modèle est contournable** : qui peut réécrire l'en-tête peut recalculer et réécrire l'empreinte — ce que fait justement le remplacement par `iskuri_header.bin`.
- Pas de CRC en fin de fichier : la queue de l'ORIGINAL est du remplissage `FF` (padding flash).

## 6. Registres RF (`sec_s3nrn82_rfreg.ORIGINAL.bin`)

- 3 056 octets de configuration analogique/RF (gains, timings, seuils du front-end 13,56 MHz).
- Début : `C0 9E 00 80 C0 07 4C 00 C4 8F E2 E2 …` — paires registre/valeur, non lié au code applicatif. À ne pas flasher seul.

## 7. Synthèse

1. **Format** : en-tête 352 o (date + version + table d'offsets + empreinte 48 o) suivi du corps ; `fw_payload.bin` = corps nu.
2. **Le patch** se résume à un **remplacement des 640 premiers octets** (en-tête + vecteurs/bootloader) par `iskuri_header.bin` ; **le code NFC est inchangé**.
3. **Intégrité** = empreinte 48 o + `memcmp`, **sans signature** → contournable par réécriture conjointe en-tête/empreinte.
4. `fw_test.bin` = simple bump de version (1 octet) sans mise à jour du hash.

> **Non effectué volontairement** : aucun flash du contrôleur ni du Proxmark3 (risque de brique, aucun gain). Analyse 100 % statique sur les `.bin` du dépôt.
