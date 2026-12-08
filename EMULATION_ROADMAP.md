# Roadmap: Emulation MIFARE Classic sur Samsung A10 (S3NRN82)
# Analyse sans repo Iskuri - reconstruit depuis REVERSE_NOTES.md + firmware local

## 1. CE QU'ON SAIT (preuves locales)

### 1.1 Le canal de flash est OUVERT et PROUVE
- Trigger: `resetprop -n nfc.fw.force_download true; svc nfc disable; sleep 3; svc nfc enable`
- Flash de l'original: REUSSI, NFC revenu sain 4.5.10
- Recuperation: bootloader ROM toujours joignable, reflash auto au reboot
- Integrite: SHA + memcmp, PAS de signature asymetrique -> modifiable

### 1.2 Le moteur Crypto1 HARDWARE existe dans le S3NRN82
- Preuve: HAL "Mifare Legacy mode:1" + "MIFARE_READER_ENABLE"
- libnfc-nci host = DELEGUE l'auth au controleur (pas de Crypto1 software cote host)
- => Le chip a un moteur Crypto1 materiel (utilise en mode LECTEUR)

### 1.3 L'emulation Classic est PROUVEE POSSIBLE (Iskuri/Wade, BH2020)
- Christopher Wade, Black Hat USA 2020: firmware custom emulant MIFARE Classic
  sur le S3NRN82 (NOTRE chip exact)
- Le HW expose le controle de parite necessaire via registres RF

## 2. RECONSTRUCTION DE functions.c (depuis REVERSE_NOTES.md)

### 2.1 Mapping des registres RF (mode carte)

Le front-end RF du S3NRN82 est a la base 0x40020000. Registres documentes:

```c
// === CONTROLE PARITE ===
// 0x40020004: bit 0x4000 = activer/desactiver controle parite
// Pour Crypto1: la parite doit etre controlable (pas auto HW)
*(volatile uint32_t*)0x40020004 |=  0x4000;  // activer parite manuelle
*(volatile uint32_t*)0x40020004 &= ~0x4000;  // desactiver (parite auto)

// === LONGUEUR EN BITS ===
// 0x40020008: nombre de bits a envoyer
// Avec parite:  len * 9  (8 data + 1 parity per byte)
// Sans parite:  len * 8
*(volatile uint32_t*)0x40020008 = numBytes * 9;  // avec parite
*(volatile uint32_t*)0x40020008 = numBytes * 8;  // sans parite

// === MODE BIT/PARITE ===
// 0x4002000c: configuration mode transmission
*(volatile uint32_t*)0x4002000c = 0x01000000;  // mode bit-level + parite

// === TRIGGER ENVOI ===
// 0x40020010: declenche la transmission
*(volatile uint32_t*)0x40020010 = 0x80003;  // envoi normal
*(volatile uint32_t*)0x40020010 = 0x80001;  // envoi court (4 bits, ATQA)

// === RESET AVANT ENVOI ===
*(volatile uint32_t*)0x40020030 = 0xFFFFFFFF;  // clear flags
*(volatile uint32_t*)0x400200A4 = 0xFFFFFFFF;  // clear flags

// === IDENTITE CARTE EMULEE ===
*(volatile uint32_t*)0x40020034 = uid;         // UID de la carte
*(volatile uint32_t*)0x4002003C = 0x4400;      // ATQA (MIFARE Classic 1K)
*(volatile uint32_t*)0x40020040 = 0x08;        // SAK (MIFARE Classic)

// === BUFFERS I/O ===
// 0x40020048: longueur commande recue (du lecteur)
// 0x40020100: buffer de REPONSE (vers le lecteur)
// 0x40020200: buffer de COMMANDE recue (du lecteur)
```

### 2.2 Crypto1 carte-side (algorithme reconstruit)

L'implementation Iskuri utilise un Crypto1 classique (memes constantes que Proxmark3/crapto1):

```c
// LFSR 48 bits
static uint64_t crypto_state;

// Constantes de feedback
#define FEEDBACK_A  0x29CE5C   // bits de feedback polynome 1
#define FEEDBACK_B  0x870804   // bits de feedback polynome 2
#define FILTER_CONST 0xEC57E80A // table du filtre non-lineaire

// Initialisation: charge la cle 48 bits
void cryptoInit(uint8_t key[6]) {
    crypto_state = 0;
    for (int i = 0; i < 6; i++)
        for (int j = 0; j < 8; j++)
            crypto_state = (crypto_state << 1) | ((key[i] >> j) & 1);
}

// Filtre non-lineaire (5 entrees -> 1 bit)
uint8_t cryptoFilter(uint64_t state) {
    // 5 constantes d'entree + table 0xEC57E80A
    // Extrait 5 bits de positions specifiques du LFSR
    // Passe dans la table de filtre -> 1 bit de sortie
    uint32_t idx = /* extraction des 5 bits aux taps definis */;
    return (FILTER_CONST >> idx) & 1;
}

// Genere 1 bit de keystream + avance le LFSR
uint8_t cryptoGetBit() {
    uint8_t output = cryptoFilter(crypto_state);
    // Feedback: XOR des bits aux positions FEEDBACK_A et FEEDBACK_B
    uint8_t fb = __builtin_parity(crypto_state & FEEDBACK_A)
               ^ __builtin_parity(crypto_state & FEEDBACK_B);
    crypto_state = (crypto_state << 1) | fb;
    return output;
}

// Parite chiffree = parite cleartext XOR bit filtre
uint8_t encryptedParity(uint8_t byte_val) {
    return checkParity(byte_val) ^ cryptoFilter(crypto_state >> 1);
}
```

### 2.3 State machine carte (protocole)

```
IDLE -> REQA/WUPA (0x26/0x52) -> repond ATQA (0x4400)
     -> SELECT (0x93, 0x95) -> anticollision/selection UID -> SAK
     -> AUTH (0x60=KeyA / 0x61=KeyB)
        -> 3-pass auth Crypto1:
           carte envoie nonce (nT)
           lecteur envoie {nR} XOR keystream + {aR}
           carte envoie {aT}
        -> canal chiffre etabli
     -> READ (0x30) -> renvoie 16 octets chiffres + CRC
     -> WRITE (0xA0) -> recoit 16 octets chiffres
     -> HALT (0x50)
```

### 2.4 Limites du code Iskuri existant (= travail restant)

| Limitation | Impact | Travail requis |
|---|---|---|
| Cle HARDCODEE (6x 0xFF) | Ne fonctionne qu'avec cle par defaut | Injecter la vraie cle dumpee |
| Nonce FIXE (01020304) | Vulnérable au rejeu, certains lecteurs rejettent | Generer nonce aleatoire (PRNG ou compteur) |
| Reponse lecteur NON VERIFIEE | Accepte n'importe quel lecteur | Verifier {aR} = f(nR, nT, key) |
| UID/ATQA/SAK hardcodes | Emule une carte generique | Injecter les vrais UID/ATQA/SAK du badge |
| Pas de donnees secteur | Repond vide aux READ | Charger le dump complet (16 secteurs) |
| Base firmware "S9" | Offsets incompatibles A10 (4.5.10) | Rebase (voir section 4) |

## 3. L'EXPLOIT: comment charger le firmware custom

### 3.1 Methode Iskuri: performNewExploit

L'exploit utilise un buffer overflow dans le driver NFC du noyau pour charger
un firmware NON SIGNE:

1. Ouvre `/dev/sec-nfc` (device char du NFC)
2. Envoie une sequence de commandes NCI forgees declenchant un overflow
3. L'overflow redirige l'execution vers le code injecte
4. Le code injecte ecrit le firmware custom dans la flash du controleur
5. Le controleur redemarre avec le nouveau firmware

Prerequis:
- Root (adb shell su)
- `/dev/sec-nfc` accessible (permissions, SELinux permissive)
- Build host (compilation ARM Thumb) + adb push

### 3.2 Alternative: flash via le canal officiel (notre methode prouvee)

On a AUSSI le canal de flash officiel:
```bash
adb shell su -c 'resetprop -n nfc.fw.force_download true; svc nfc disable; sleep 3; svc nfc enable'
```

MAIS: ce canal flashe le firmware DEPUIS `/vendor/firmware/sec_s3nrn82_firmware.bin`.
Pour l'utiliser avec un firmware custom:
1. Remount /vendor en rw (Magisk ou mount -o remount,rw /vendor)
2. Remplacer sec_s3nrn82_firmware.bin par notre version custom
3. Trigger le flash force

Avantage: pas d'exploit, juste root + remplacement fichier.
Inconvenient: le HAL verifie le hash -> il faut recalculer le digest dans l'en-tete
(ou utiliser iskuri_header.bin qui bypass cette verification).

### 3.3 Strategie recommandee: HYBRIDE

1. Premiere approche: canal officiel + iskuri_header.bin (simple)
   - Remplacer l'en-tete par iskuri_header.bin (bypass verification)
   - Modifier le payload (code emulation)
   - Flash via force_download
   
2. Fallback: exploit Iskuri (si le HAL refuse)
   - Reconstruire l'exploit depuis la description dans REVERSE_NOTES.md
   - Plus complexe mais prouve fonctionnel (BH2020)

## 4. REBASE S9 -> A10 (4.5.10) : evaluation du travail

### 4.1 Pourquoi un rebase est necessaire

Le firmware Iskuri cible le Galaxy S9 (version firmware inconnue, probablement ~3.x.x).
Notre A10 a la version 4.5.10. Les differences potentielles:

| Aspect | Impact rebase | Difficulte |
|---|---|---|
| Adresses de registres RF (0x40020xxx) | Probablement IDENTIQUES (meme chip S3NRN82) | Faible |
| Table de vecteurs / entry point | DIFFERENT (en-tete firmware different) | Moyen |
| Taille firmware / layout memoire | Peut differer (plus de code en 4.5.10) | Moyen |
| Adresses des fonctions internes | DIFFERENTES (code recompile) | Eleve |
| Registres de controle NCI/HAL | Probablement similaires | Faible |

### 4.2 Ce qui ne change PAS (meme silicium)

Le S3NRN82 est le MEME chip dans le S9 et l'A10. Donc:
- Les registres RF 0x40020xxx sont IDENTIQUES (cibles en dur dans le silicium)
- Le moteur Crypto1 HW est le meme
- Le comportement electrique/RF est le meme
- Le protocole de flash bootloader est le meme

### 4.3 Ce qui change (firmware different)

Le firmware 4.5.10 vs le firmware S9:
- **Taille**: notre firmware = 151 852 octets (en-tete 352 + payload 151 500)
- **En-tete**: format identique (352 octets) mais valeurs differentes
- **Code**: recompile, fonctions aux memes adresses seulement par chance
- **Layout memoire**: SP = 0x20003000, base code = 0x2000 (depuis notre analyse Ghidra)

### 4.4 Approche de rebase

**Option A: Firmware complet custom (recommandee)**

Ecrire un firmware MINIMAL qui:
1. Initialise le SP et les vecteurs d'interruption
2. Configure les registres RF pour le mode carte NFC-A
3. Implemente la state machine MIFARE Classic (anticollision + Crypto1)
4. Repond aux commandes READ/WRITE avec les donnees du dump

Avantages:
- Pas besoin de comprendre le firmware stock 4.5.10
- Code compact (~2-4 Ko, le payload fait 151 Ko -> largement la place)
- Registres RF identiques (meme chip) -> le code Iskuri marche tel quel
- Base = iskuri_header.bin (table de vecteurs deja la)

Inconvenients:
- Pas de NCI normal (le telephone voit "NFC mort" pendant l'emulation)
- Pas de retour au mode normal sans reflash

**Option B: Patch du firmware stock**

Injecter le code d'emulation DANS le firmware 4.5.10 existant:
1. Trouver une zone libre (padding 0xFF en fin de payload)
2. Injecter le code Crypto1 + state machine carte
3. Detourner un handler (listen mode ou init) vers notre code
4. Garder le reste fonctionnel

Avantages:
- NFC normal reste fonctionnel (sauf quand on emule)
- Activation/desactivation possible

Inconvenients:
- Necessite de reverser les entry points du firmware 4.5.10 (LONG)
- Risque de casser le firmware stock

**Recommandation: Option A pour le PoC, Option B pour la version finale.**

### 4.5 Estimation du travail de rebase

| Tache | Duree estimee | Prerequis |
|---|---|---|
| Ecrire le firmware minimal (option A) | 1-2 semaines | Toolchain ARM Thumb, registres RF documentes |
| Adapter iskuri_header.bin au layout 4.5.10 | 2-3 jours | Comprendre le format d'en-tete |
| Injecter les vraies cles/UID/donnees | 1-2 jours | Dump du badge (DEJA FAIT) |
| Implementer nonce aleatoire + verif auth | 3-5 jours | Crypto1 open source (crapto1) |
| Tester contre lecteur Hexact | 1-2 jours | Acces physique au lecteur |
| **TOTAL PoC (option A)** | **~3-4 semaines** | |
| Patch firmware stock (option B) | +2-4 semaines | Reverse firmware 4.5.10 dans Ghidra |
| **TOTAL version finale** | **~2-3 mois** | |

## 5. DONNEES DU BADGE HEXACT (deja dumpees)

D'apres le projet local, on dispose de:
- Cle A = "HEXACT" (484558414354) pour tous les secteurs
- Cle B = specifique au site (dumpee)
- UID du badge original
- Dump complet des 16 secteurs (incluant secteur 9 = credential chiffre)
- ATQA = 0x0004, SAK = 0x08 (MIFARE Classic 1K standard)

Pour l'emulation: il faut charger ces donnees dans le firmware custom
(cles + UID + contenu des blocs en constantes dans le code).

## 6. TOOLCHAIN NECESSAIRE

```
1. arm-none-eabi-gcc (compilation firmware Cortex-M, Thumb)
   -> apt install gcc-arm-none-eabi  OU  ARM Developer toolchain
   
2. Linker script custom:
   - Code a 0x2000 (base du firmware)
   - RAM a 0x20000000
   - Stack a 0x20003000
   
3. Script de packaging:
   - Assembler: iskuri_header.bin (352o) + firmware_custom.bin
   - OU: en-tete stock + hash recalcule + firmware_custom.bin
   
4. Script de flash:
   - adb push firmware_final.bin /vendor/firmware/sec_s3nrn82_firmware.bin
   - resetprop + cycle NFC
   
5. Script de recuperation:
   - adb push sec_s3nrn82_firmware.ORIGINAL.bin /vendor/firmware/...
   - resetprop + cycle NFC (ou simple reboot)
```

## 7. RISQUES ET MITIGATIONS

| Risque | Probabilite | Mitigation |
|---|---|---|
| Brick du controleur NFC | Faible (bootloader ROM) | Reflash original via bootloader |
| Registres RF differents S9/A10 | Tres faible (meme chip) | Verification empirique 1er flash |
| Hash/integrite bloque le flash | Moyenne | Utiliser iskuri_header.bin (bypass) |
| Lecteur Hexact detecte l'emulation | Moyenne | Timing + nonce aleatoire + toutes les donnees |
| SELinux bloque /vendor/firmware | Faible (root Magisk) | Magisk mount ou remount |

## 8. RESUME EXECUTIF

**L'emulation MIFARE Classic in-phone sur le Samsung A10 est REALISABLE.**

Preuves:
- Canal de flash: ouvert et prouve (notre travail)
- Moteur Crypto1 HW: existe dans le chip
- Emulation Classic: prouvee possible (Iskuri/Wade, BH2020, meme chip)
- Registres RF: documentes (mapping complet depuis functions.c)
- Donnees du badge: dumpees (cles + UID + secteurs)

Travail restant = INGENIERIE (pas recherche):
1. Ecrire ~500-1000 lignes de C (firmware minimal + Crypto1 + state machine)
2. Compiler avec toolchain ARM Thumb
3. Packager avec l'en-tete (iskuri_header.bin ou custom)
4. Flash via canal prouve
5. Test contre lecteur reel

Duree estimee: 3-4 semaines pour le PoC, 2-3 mois pour version robuste.
La difficulte principale n'est PAS le reverse (fait) mais l'implementation
et le debug du timing Crypto1 en temps reel contre un vrai lecteur.
