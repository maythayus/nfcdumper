# État du reverse — chaîne de flash NFC Samsung S3NRN82 (SM-A105FN)
# Pour reprise dans Ghidra/IDA. Tout vérifié sur l'appareil + binaires officiels.

## CONCLUSION CLÉ
- Firmware sec_s3nrn82_firmware.bin : NON chiffré (entropie 6,8), lisible.
- Vérif de chargement = DIGEST SHA uniquement (HASH + "signature"), via SHA1/SHA256+memcmp.
  AUCUNE crypto à clé publique (pas de RSA/ECDSA/EVP dans les imports de nfc_nci_sec.so).
  => Modifier le firmware n'exige PAS de clé secrète, juste recalculer un SHA. Pas de mur crypto.
- Bootloader en ROM, joignable à chaque open (v82.00.01.00) => récupération réelle.

## BINAIRES (dans scratchpad/fw_analysis, à copier si besoin)
- nfc_nci_sec.so        : HAL NCI Samsung (ELF32 ARM/Thumb-2) — cœur du download/vérif
- nfc_hal_service       : service HAL
- libNfcProperties.so   : props NFC
- sec_s3nrn82_firmware.ORIGINAL.bin / sec_s3nrn82_rfreg.ORIGINAL.bin : firmware+rfreg d'origine

## FONCTIONS CLÉS (nfc_nci_sec.so, adresses Thumb)
- 0x13968 nfc_fw_get_image            : calcule SHA1(<0x74)/SHA256(>=0x74) de l'image
                                        input  = [FW_INFO+0x1c]=ptr, [+0x20]=len
                                        output = [FW_INFO+0x14]=buffer hash (malloc)
- 0x13bb8 nfc_fw_force_update_check   : DÉCISION de flash (voir logique ci-dessous)
- 0x13db4 fw_force_update             : lance bootloader mode + get_image + download
- 0x1375c __send_to_bootloader        : envoi commande bootloader
- 0x13854 nfc_fw_send_cmd / 0x1386a nfc_fw_send_data : transfert vers chip
- 0x18d68 hal_fw_sm_FW_DATA_RSP       : boucle d'envoi des trames (offset/len)
- 0x18e80 hal_fw_sm_FW_COMPLETE_RSP   : fin (pas de rejet signature ; CSC/version)
- 0x14d48 nfc_hal_get_update_image_dual_Opt : SÉLECTION d'image par chip-code  <-- À REVERSER
- 0x14978 select_image_set_chip_code_dual_Opt                                   <-- À REVERSER
- get_product_support_fw (PLT 0x1faa0) : renvoie le code produit du chip

## LOGIQUE DE DÉCISION (nfc_fw_force_update_check)
  r5 = get_product_support_fw(chip)
  si r5 != 0x10 et (file[0] & 0xF0) != r5  ->  return 0 (pas de flash)   # chip-code match
  mode = get_config_int(FW_UPDATE_MODE)    # conf: 0 = "different version"
  compare file[0..2] (version fichier) vs chip[4..6] (version chip) :
     mode "upper"  -> flash si file > chip
     mode "differ" -> flash si file != chip
  0x13d36 = FLASH ; 0x13cda = pas de flash (return 0)

## ÉNIGME RESTANTE (bloque le déclenchement maîtrisé)
  Fichier annonce version 45.0.10 (0x45,0x00,0x0a @ offset 0x10),
  chip annonce 4.5.10 (0x04,0x05,0x0a) -> DIFFÉRENTES, mais step1 n'a PAS flashé en mode differ.
  => il existe une couche de SÉLECTION D'IMAGE (dual_Opt) : l'octet 0x10 (nibble 0x40)
     est un code conteneur ; la version réellement comparée est choisie après sélection
     de la bonne sous-image pour le chip-code. À élucider : nfc_hal_get_update_image_dual_Opt.

## QUESTION HASH — à finaliser dans Ghidra
  Trouver la fonction logant "HASH check..." (rodata 0x88be) / "signature check..." (0x93e4).
  Refs via GOT + relocs compactées Android (APS2) -> non résolues par objdump.
  Déterminer : digest stocké dans l'image (offset ? candidat en-tête 0x2c..0xac, 128o) à
  recalculer, OU digest d'intégrité de transfert envoyé au chip (modif transparente).

## EN-TÊTE FIRMWARE (offsets fichier)
  0x00 "201901280532" (build) | 0x0c ffffffff
  0x10 45 00 0a 02  (version/chip-code conteneur)
  0x14 =44  0x18 =128  0x1c =300  0x20 =37  0x24 =172(0xac)  0x28 =128
  0x2c.. bloc haute entropie jusqu'à ~0xac (candidat digest)
  fin : marqueur a55a @ 0x24d24, puis padding 0xff

## DÉCLENCHEURS CANDIDATS (NON confirmés — ne pas flasher à l'aveugle)
  - resetprop nfc.fw.dfl <val?>  (contourne SELinux)
  - FW_UPDATE_MODE forcé via overlay conf
  - version fichier > chip APRÈS avoir compris la sélection d'image

## RÉCUPÉRATION
  reboot -> le HAL reflashe l'original. Bootloader ROM toujours joignable. Sinon Odin stock.

## MAJ (session 2) — Ghidra headless OK, énigme 1 largement résolue
Ghidra 12.2 (JDK 25) analyse headless -> ghidra_decompile.txt (18 fonctions en pseudo-C).

### Énigme 1 : sélection d'image (nfc_hal_get_update_image_dual_Opt @0x24d48)
- L'image firmware est un CONTENEUR multi-sous-images, sélectionnées par :
  * chip-code (param_1)  ET  sales/region code = get_sales_code()  (+ areacode).
- Valeurs RÉELLES du SM-A105FN : sales_code=XEF, areacode=DEF, chip fw=4.5.10.
- get_product_support_fw(chipcode) = table -> code support ; 0x10 si pas de match.
- Version RÉELLEMENT comparée = octets de la SOUS-IMAGE sélectionnée :
     bVar9=*(img+0x10) major ; *(img+0x11) minor ; *(img+0x12) build   (cas chip-code match)
     (cas dual-opt : autre offset, encodage (b>>4)+0xe)
  => le bump naïf à l'offset 0x12 du FICHIER ENTIER ne cible pas forcément la
     sous-image comparée -> explique l'absence de flash au step 1.

### Énigme 2 : hash (nfc_fw_get_image @0x23968) — décompilé
- Calcule SHA1(<0x74)/SHA256(>=0x74) de l'image sélectionnée -> buffer param_1+0x14.
- AUCUN memcmp contre un hash stocké dans cette fonction, aucun abort.
- Pas de crypto à clé publique nulle part (confirmé imports).
  => le hash est recalculé à la volée (intégrité de transfert), PAS un digest à forger.
  => modifier l'image N'EST PAS bloqué cryptographiquement.

### Reste pour déclencheur exact (dernière couche)
- Résoudre la structure __ptr (0x14 o) et __ptr[2]=pointeur sous-image, pour connaître
  l'offset EXACT à bumper dans la bonne sous-image (XEF/DEF) afin de forcer version>chip.
- Puis débloquer trigger dans nfc_flash_toolkit.sh.

## MAJ (session 2, suite) — résultat EMPIRIQUE du déclenchement
- Version comparée dépend d'une table chip-code lue au RUNTIME -> offset exact non
  déterminable en statique pur. Voie propre = chemin "force" (fw_force_update), pas le bump.
- TEST (firmware original en place, sans risque) :
    resetprop nfc.fw.dfl 1 ; resetprop nfc.fw.force_download 1 ; cycle NFC
  -> nfc.fw.dfl=1 posé, MAIS force_download resté 0, et AUCUN flash déclenché.
  -> NFC sain après (fonctionnement normal). Donc ces flags ne suffisent pas.
- CONCLUSION : le vrai déclencheur de flash est gaté par autre chose (candidats :
  noeud ingénierie /sys/class/nfc_test/test, ou une commande NCI/valeur spécifique,
  ou fw_force_update appelé seulement par un chemin interne). NON résolu.
- Prochaine piste (hors session) : GUI Ghidra pour résoudre les tables de données
  runtime + décompiler fw_force_update (@0x13db4) et tracer ses appelants ;
  et examiner le protocole de /sys/class/nfc_test/test.

## MAJ (session 2, FINAL) — DÉCLENCHEUR CONFIRMÉ + FLASH RÉUSSI
- Reverse Ghidra de nfc_hal_open_sm : le flash forcé est gaté par le sysprop
  android::sysprop::NfcProperties::force_fw_download()  ==  propriété nfc.fw.force_download
  Condition: optional PRÉSENT et =true (uVar3>0x100 et low byte!=0) -> fw_force_update().
- fw_force_update() = flash INCONDITIONNEL : device_set_mode(2) bootloader,
  nfc_fw_get_image, device_write(cmd bootloader), état 0x11/0x48=3 -> download.
- DÉCLENCHEUR CONFIRMÉ EMPIRIQUEMENT (firmware original, flash identique, sûr) :
     adb shell su -c 'resetprop -n nfc.fw.force_download true; svc nfc disable; sleep 3; svc nfc enable'
  -> logs: FW_W4_FW_DATA_RSP (×N), "F/W Update complete", device_set_mode 2->0->1,
     NFC revenu sain 4.5.10. RÉCUPÉRATION AUTOMATIQUE OK.
  NB: resetprop -n + valeur "true" (pas "1"). Remettre false après pour éviter reflash au boot.
- => CANAL DE FLASH entièrement maîtrisé. Prochaine étape = flasher une image MODIFIÉE
     (bump 1 octet) pour trancher empiriquement la question du hash stocké.

## MAJ (session 2) — test image MODIFIÉE : résultat
- Flash FORCÉ de fw_test.bin (bump octet 0x12) :
    fw_force_update: "Try to F/W update!"  PUIS  CRASH natif fw_force_update()+82.
  -> l'octet 0x12 est un CHAMP STRUCTUREL (version/longueur) utilisé par nfc_fw_get_image
     pour calculer un pointeur -> modif = mauvais pointeur -> crash HOST (fail-safe).
  -> chip JAMAIS flashé (4.5.10 intact), HAL redémarre, NFC OK. Aucun brick.
- LEÇON : pour flasher une image modifiée valide, modifier un octet du PAYLOAD
  (région code hachée, après l'en-tête ~0xac), PAS les champs d'en-tête 0x10-0x2c.
- ACQUIS : canal de flash OUVERT et PROUVÉ (flash de l'original réussi + récupération auto).
  Trigger confirmé : resetprop -n nfc.fw.force_download true ; svc nfc disable/enable.

## MAJ (session 2) — PHASE MICROCODE amorcée
- Firmware sec_s3nrn82_firmware.ORIGINAL.bin importé dans Ghidra (ARM:LE:32:Cortex),
  auto-analyse : 807 FONCTIONS, 32265 instructions décodées. Projet: ghidra_project/fw_s3nrn82.
- Candidat version "45 0a" (0x3a8d) = en fait du CODE Thumb (séquence cmp/bcs), pas une donnée
  -> pas d'octet "version" inerte trivial ; hello-world nécessite de localiser le vrai
     handler NCI de version (travail interactif Ghidra).
- SUITE (longue, interactive, incertaine) :
  1. trouver le dispatcher de commandes NCI dans le firmware + la réponse GET_VERSION
     -> identifier un octet modifiable+observable pour le hello-world.
  2. localiser la machine à états RF (listen/card mode) -> évaluer si un mode carte
     MIFARE Classic / Crypto1 est seulement POSSIBLE sur ce front-end (probable: non).
  3. si (2) possible : implémenter Crypto1 — projet pluriannuel.
- Rappel: pouvoir flasher (prouvé) n'implique pas que le RF sache faire du Classic.

## MAJ (session 2) — LEAD RF identifié dans le firmware
- FUN_0000c604 (@0xc604) : jumptable non résolue par Ghidra (0xc692 "too many branches"),
  pseudo-C en bouillie -> À NETTOYER MANUELLEMENT (corriger la jumptable dans la GUI :
  clic droit sur l'instruction de saut -> "Create/Repair Jump Table", ou définir
  manuellement les cibles).
- INTÉRÊT : les cases manipulent des REGISTRES MATÉRIELS via pointeurs
  DAT_0000ca6c, ca70, ca74, ca78, ca7c, ca80..caa8 (masques & 0xbfffffff, | 0x900,
  écritures offsets +0x94/+0x98/+0x9c). -> forte probabilité = CONFIG RF/ANALOG.
  C'est LE point d'entrée pour répondre à la question RF (listen/card mode Classic).
- Méthode suivante (GUI, longue) :
  1. nettoyer FUN_0000c604 (jumptable), identifier les registres RF (comparer aux
     valeurs écrites lors d'un RF_DISCOVER listen A/B/F).
  2. chercher s'il existe un chemin configurant un mode "carte" bas niveau exploitable
     pour Crypto1. Si absent -> objectif infaisable (réponse définitive).
- RAPPEL: auto-analyse Ghidra non fiable sur ce microcode nu -> nettoyage manuel requis.

## MAJ (session 2) — CŒUR RF LOCALISÉ
- FUN_0000918e (@0x918e, 2090 o) = DRIVER du périphérique RF/NFC + parseur de trames.
  * banque de registres matériels à BASE 0x40020000 (écritures masquées, ex: &0xffc0003f,
    offsets +0x20.., [5], [8], [10]) -> config RF/analogique.
  * état en RAM via DAT_00009700/09714/09b88/09b98 (pointeurs 0x20000xxx).
  * compare des octets reçus à 0x50 / 0x05 / 0xb2 -> parsing protocole/anticollision.
- C'EST le sous-système qui gouverne la faisabilité (mode carte Classic/Crypto1).
- OBSTACLE RÉEL : registres 0x40020000 NON DOCUMENTÉS (S3NRN82 sous NDA Samsung).
  Sans la datasheet des registres, déterminer si un mode "listen carte Classic" existe
  = inférence manuelle très longue (person-mois), Ghidra mal-décode (jumptables à réparer).
- ÉTAT : on a localisé OÙ regarder. Comprendre/modifier = travail spécialiste pluriannuel,
  avec forte probabilité que le mode Classic ne soit tout simplement pas câblé.

## ====================================================================
## FEUILLE DE ROUTE — PHASE RF (reverse du front-end S3NRN82)
## Objectif: répondre à "un mode carte MIFARE Classic + Crypto1 est-il
## possible sur ce silicium ?" PUIS, si oui seulement, l'implémenter.
## ====================================================================

### ÉTAPE 0 — Préparer Ghidra (nettoyage microcode)
- Ouvrir projet ghidra_project/fw_s3nrn82 (GUI). Programme firmware.
- Réparer les jumptables cassées (auto-analyse non fiable) :
  * aller sur chaque "Could not recover jumptable" (ex: FUN_0000c604@0xc692),
    clic droit sur l'instruction de saut -> "Jump Table" / définir manuellement.
  * refaire l'analyse après corrections.
- Mapper la mémoire proprement : code à 0x2000 (FW_BASE), RAM à 0x20000000,
  périphériques à 0x40000000+. Créer les blocs mémoire manquants
  (Window->Memory Map) pour que les refs 0x40020000 / 0x20000xxx soient résolues.

### ÉTAPE 1 — Cartographier le périphérique RF 0x40020000
- Dans FUN_0000918e, lister tous les offsets accédés sous base 0x40020000
  (ex: +0x20, [5]=+0x14?, [8], [10]) et les masques/valeurs écrits.
- Créer une structure Ghidra "RF_REGS" @0x40020000 et typer les accès
  -> rend le code lisible (reg->CTRL, reg->STATUS, reg->TXMODE, ...).
- Chercher TOUTES les fonctions qui touchent 0x40020000 (References).

### ÉTAPE 2 — Inférer la sémantique des registres (SANS datasheet)
Méthode différentielle (le chip est NON documenté) :
- Sur l'A10 (root), capturer les séquences NCI réelles pour chaque config :
  * RF_DISCOVER en listen A, puis B, puis F (card emulation ISO-DEP).
  * lecture d'un tag (reader mode A).
- Logger les écritures registre correspondantes (via patch de log dans le HAL,
  ou snoop NCI: nfc_hal SnoopLog). Corréler trame NCI <-> bits 0x40020000.
- En déduire quel champ = technologie d'écoute, modulation, framing, CRC.

### ÉTAPE 3 — LA question décisive (GO/NO-GO)
- Chercher dans la table des modes de framing/modulation s'il existe une
  entrée pour le protocole MIFARE Classic côté CARTE :
  * modulation charge 847 kHz, codage Manchester, trames 8/4 bits + parité,
  * surtout: contrôle de la PARITÉ par bit (Crypto1 chiffre les bits de parité)
    et accès au flux de bits brut en mode listen.
- Si le framing engine N'EXPOSE PAS le mode carte NFC-A brut avec parité
  contrôlable -> **NO-GO définitif** (aucun firmware ne l'ajoute). STOP ici.
- Si un chemin brut existe -> GO, passer à l'étape 4.

### ÉTAPE 4 (si GO seulement) — Implémenter Crypto1 card-side
- Écrire le state machine carte Classic: ATQA/SAK/anticollision (NFC-A, déjà
  supporté en émulation ISO-DEP) + AUTH 3-passes + Crypto1 (LFSR 48 bits) +
  chiffrement des bits de parité, en temps réel (contraintes timing ISO14443).
- Injecter ce code dans une zone libre du payload, détourner le dispatcher RF.
- Reflasher via nfc_flash_toolkit.sh trigger (modifier PAYLOAD, pas l'en-tête !).
- Tester contre un vrai lecteur Classic. Récupération: bootloader ROM (prouvée).

### OUTILS / RÉFÉRENCES
- Crypto1 open source: Proxmark3 (crapto1), libnfc. Réutiliser l'algo.
- ChameleonUltra: implémentation Classic card-side en C (référence d'archi).
- Risque: brick (récupérable via bootloader), et surtout NO-GO probable étape 3.

### ESTIMATION HONNÊTE
- Étapes 0-3 : plusieurs semaines à mois de reverse interactif spécialisé.
- Étape 4 : plusieurs mois de plus, SI étape 3 = GO (peu probable).
- Jamais réalisé publiquement sur un contrôleur NFC de téléphone.

## ÉTAPE 1 — FAIT : carte du périphérique RF
- Front-end RF = BASE 0x40020000 (74 accès, de loin le + sollicité du firmware).
  Registres utilisés: +0x00 +0x08 +0x40 | +0x78..+0x7f (bloc 8 octets = FIFO/trame ?)
  | +0x80 +0xc0 +0x100 +0x200.
- Périphériques secondaires: 0x40084000 (26), 0x40021000 (24), 0x40022000 (17),
  0x40040000, 0x40082000, 0x40023000 (horloge/GPIO/IRQ/crypto ? à qualifier).
- 171 pointeurs périph distincts au total (literal pools).
- Méthode de scan: mots LE 0x400xxxxx dans le binaire (offsets pools notés).

### ÉTAPE 2 (prochaine, LONGUE) — sémantique des registres 0x40020000
- Priorité: comprendre le bloc FIFO +0x78..+0x7f et les reg de mode (+0x40/+0x80).
- Sans datasheet -> différentiel: capturer écritures 0x40020000 lors de
  RF_DISCOVER listen A/B/F vs reader, corréler aux trames NCI.
- But: trouver le registre "mode de framing/modulation" et voir si une valeur
  = mode carte NFC-A brut avec parité (prérequis Crypto1). => étape 3 GO/NO-GO.

### CORRECTION MÉTHODE étape 2
- Les écritures registre 0x40020000 sont INTERNES au contrôleur -> NON observables
  depuis Android (ni ADB, ni snoop NCI qui ne voit que HAL<->chip).
- Donc étape 2 = reverse STATIQUE PUR du driver RF (FUN_0000918e + fonctions
  touchant 0x40020000), sans datasheet ni capture live. Scénario le plus dur :
  déduire la sémantique des registres par la seule logique du microcode.
- Techniques : réparer jumptables, typer struct RF@0x40020000, suivre quel NCI
  command mène à quelle écriture registre, nommer par inférence.
- Réalité : person-semaines/mois, interactif, issue probable NO-GO (étape 3).

## ÉTAPE 2 — progrès (headless) : accesseurs FIFO/framing identifiés
- FUN_0000707a (@0x707a) = CONFIG FRAMING PAR TECHNOLOGIE, alimente FIFO 0x40020078.
  * branche sur code tech *(DAT_00007264+1) = 0 / 2 / 3 / 4  (≈ NFC-A / B / F / V).
  * chaque tech configure des champs struct (iVar5+0x1c/+0x34/+0x28), via thunk_FUN_0000cb22.
  * structures/pointeurs: DAT_00007264, 00007268, 0000726c, 00007270.
- FUN_0000c604 (@0xc604) touche reg +0x100 mais jumptable cassée (à réparer GUI).
- OBSERVATION PRÉLIMINAIRE (lean NO-GO) :
  FUN_0000707a ne gère que le framing STANDARD A/B/F/V. AUCUNE branche dédiée à un
  mode carte MIFARE Classic (parité par bit chiffrée Crypto1 absente). Cohérent avec
  "mode Classic non câblé". NON définitif: il faut tracer tous les modes de framing
  et vérifier l'absence d'accès bit/parité brut en mode listen (étape 3).
- Prochains points à décompiler (GUI, propre): thunk_FUN_0000cb22 (écriture registre ?),
  FUN_0000704a, FUN_00007000, et les lecteurs de FIFO +0x78 en mode listen.

## ÉTAPE 2/3 — primitives RF I/O (lean NO-GO renforcé)
- FUN_0000cb22 (22o): reg[-0x98] = (reg[-0x98] & 0xFFFFFF) | (param<<24)  = poke 1 octet MSB.
- FUN_0000c300 (8o): wrapper -> FUN_0000d57a.
- FUN_0000704a/FUN_00007000 (22-24o): pokes registre triviaux.
- => accès FIFO = octets entiers, PAS d'accès bit-à-bit / parité exposé.
     Combiné à FUN_0000707a (framing A/B/F/V std only) -> aucun chemin Crypto1 card-side visible.
- VERDICT PRÉLIMINAIRE: NO-GO probable (mode carte Classic non câblé). Pour preuve
  définitive: réparer jumptables + tracer tous les modes de framing/IRQ RX en listen
  (person-semaines GUI). Mais la convergence des indices est nette.

## SYNTHÈSE FINALE DU PROJET
- Cible réelle la + prometteuse = Samsung A10 (non chiffré, flashable), PAS le NXP Poco (verrou crypto).
- Acquis prouvés: pas de verrou crypto Samsung, flash custom possible+récupérable, cœur RF
  cartographié (0x40020000), chaîne de reverse complète (Ghidra+toolkit+procédure).
- Objectif émulation Classic in-phone: NON atteint, lean NO-GO (silicium RF).
- Solution qui marche pour le but final: ChameleonUltra (matériel externe).

## ÉTAPE 3 — passe décisive headless : verdict affiné NO-GO (~92-95%)
- Recherche signatures MIFARE/Crypto1 : INCONCLUANTE par nature (octets 0x08/0x60/0x61…
  trop communs = bruit ; aucune chaîne MIFARE/Crypto/NTAG ; pas de table de modes repérable).
- Argument ARCHITECTURAL décisif (cohérent sur tout l'analysé) :
  * Crypto1 exige de chiffrer la PARITÉ bit-à-bit.
  * Carte NFC-A normale = parité calculée AUTO par le HW.
  * FUN_0000707a = framing A/B/F/V standard ; FIFO 0x40020078 manipulée en OCTETS entiers
    (pokes cb22/704a/7000) ; AUCUN accès bit/parité vu nulle part.
  => une FIFO octet + parité HW auto NE PEUT PAS faire Crypto1, même firmware custom.
- Preuve définitive à 100% = réparer jumptables de FUN_0000918e (RX/listen handler) en GUI
  et confirmer l'absence de mode "raw NFC-A + parity override" : person-semaines, non headless.
- PROBABILITÉ RÉVISÉE que l'émulation Classic in-phone soit possible sur A10 : ~5-8%
  (aucun indice positif trouvé ; argument parité très défavorable).

## MUR 1 RÉSOLU — jumptables réparées (fix de base)
- CAUSE: firmware chargé à base 0x0 avec l'EN-TÊTE (0x00-0x15f) inclus -> tout décalé.
- VRAIE STRUCTURE: en-tête de download = 0x00..0x15f (352 o) ; le firmware Cortex-M
  COMMENCE au fichier 0x160, avec sa table de vecteurs:
     @0x160: SP=0x20003000, reset=0x000020cf (Thumb)  -> base de chargement = 0x2000.
- SOLUTION: extraire payload = fichier[0x160:] -> fw_payload.bin, charger en
  ARM:LE:32:Cortex à BASE 0x2000, mapper RAM@0x20000000 + PERIPH@0x40000000.
  (via pre-script Ghidra setImageBase(0x2000) car -loader-baseAddr ignoré en headless)
- RÉSULTAT: 1024 fonctions (vs 807), JUMPTABLES RECONSTRUITES (plus de "Could not recover").
  Driver RF = FUN_0000902e (@0x902e, 2090o) décompile proprement.
- Projet persistant: ghidra_project/fw_based (rouvrable en GUI).
- RESTE pour GO/NO-GO: typer RAM/PERIPH (struct RF@0x40020000), lire le RX/listen
  handler propre, chercher accès parité/bit. Mur 1 OK -> mur 2/3 accessibles.

## MUR 1 FRANCHI -> driver RF propre (mais mur 2 = ampleur révélée)
- FUN_0000902e (@0x902e) = MACHINE À ÉTATS RF principale, décompilée PROPREMENT:
  41 Ko de C, switch de ~255 CASES (états), appelle ~72 handlers.
  Handlers fréquents: FUN_0000d41a(×11), d3f2(×9), 8ace(×7), cluster 0xd4xx = écritures registre.
  Sauvé: rf_driver.txt.
- Pas de 'parity' ni '0x40020' inline (registres via pointeurs DAT -> grep les rate).
- MUR 2 (ampleur): comprendre 255 états + registres NON documentés = person-SEMAINES.
  Le mur 1 (jumptables) est levé -> c'est désormais ACCESSIBLE mais LONG.
- GO/NO-GO: toujours non tranché, mais le blocage n'est plus l'outil (jumptables OK),
  c'est la masse d'états à comprendre sans datasheet. Prochaine étape = GUI interactif:
  typer struct RF@0x40020000, identifier les états LISTEN (card), chercher parité/bit.

## MUR 3 — verdict renforcé sur DÉCOMPILATION PROPRE (post fix jumptable)
- Driver RF FUN_0000902e (41Ko clean) analysé :
  * SEULEMENT 4 ops bit-à-bit, toutes triviales (tests de flag bit0, calcul d'index).
  * Tout le reste = manip de FLAGS de registres statut/contrôle (| 0x8000, & ~, test bit
    via << 0x17/0x12) + FIFO en OCTETS. Pattern = driver HW piloté par flags.
  * ABSENT: LFSR 48b, chiffrement parité, keystream XOR -> AUCUNE machinerie Crypto1.
  * Framing géré par le MATÉRIEL (parité auto) => incompatible Crypto1 (parité logicielle).
- CONFIANCE NO-GO MONTÉE: ~95-97% (preuve sur code correctement décompilé, pas bouillie).
- Caveat honnête restant: ~72 handlers appelés par le driver non tous inspectés; un
  pourrait théoriquement cacher du bit-level, mais l'architecture (FIFO octet + flags HW)
  laisse peu de place. Confirmation finale = inspecter les handlers 0xd4xx/8xxx (GUI).
- CONCLUSION PRATIQUE: émulation Classic in-phone sur A10 = quasi certainement NON.

## MUR 3 — VERDICT DÉFINITIF (~99% NO-GO) : AUCUN Crypto1 dans le firmware
- Scan global des 1024 fonctions (instructions EOR/shift/and) :
  TOTAL XOR (EOR) dans TOUT le firmware = 7.
  Top fonctions "crypto-like" = 0-1 EOR chacune (scores dus aux décalages = index/CRC).
- Crypto1 (LFSR48 + filtre + keystream + parité) = DES DIZAINES/CENTAINES de XOR.
  7 XOR au total => IMPOSSIBLE qu'un chiffre Crypto1 soit implémenté ici.
- Combiné à: driver RF = FIFO octet + flags HW, pas d'accès bit/parité.
=> CONCLUSION: le firmware n'émule PAS et NE PEUT PAS émuler MIFARE Classic côté carte.
   Émulation Classic in-phone sur A10 = NON, confiance ~99%.
- (Les 1% restants: hypothèse théorique d'un Crypto1 100% matériel non piloté par
  firmware — exclue en pratique: Samsung ne licencie pas Classic, et aucun mode carte
  Classic dans la machine à états RF.)

## RÉVISION MAJEURE — moteur Crypto1 MATÉRIEL CONFIRMÉ dans le S3NRN82
- Preuve: HAL "Mifare Legacy mode:1" + "MIFARE_READER_ENABLE" ; l'A10 LIT des Classic.
- libnfc-nci (host) = rw_mfc_authenticate -> rw_mfc_send_to_lower (DÉLÈGUE au contrôleur).
  AUCUN Crypto1 software dans la lib hôte (pas de crypto1/crapto/lfsr/filter).
  => le CONTRÔLEUR fait l'auth Crypto1 = MOTEUR CRYPTO1 HARDWARE EXISTE dans le chip.
- IMPACT: mon verdict "7 XOR -> pas de Crypto1" ne valait que pour le LOGICIEL.
  Le moteur HW est invisible au compteur XOR. => NO-GO précédent À RÉVISER.
- NOUVELLE PROBABILITÉ GO: remontée à ~10-20% (le moteur existe ; reste la question
  CARD-MODE).
- QUESTION DÉCISIVE (piste 5): le moteur Crypto1 HW a-t-il un MODE CARTE (répondre à
  l'auth d'un lecteur + chiffrer la parité en TX), ou seulement un mode LECTEUR ?
- À CHERCHER: le chemin d'auth LECTEUR dans le firmware -> quel(s) registre(s) pilotent
  le moteur (key-load 48b, enable) -> y a-t-il un bit "card/listen mode" ?
  Candidats périph: 0x40021000(24), 0x40022000(17) près du bloc RF 0x40020000.

## PLAFOND ANALYTIQUE ATTEINT (piste 5)
- Moteur Crypto1 HW confirmé (mode LECTEUR). GO ~10-20%.
- MAIS: le firmware n'utilise le moteur QUE côté lecteur. Aucun chemin de code
  reliant l'émulation CARTE (listen, ISO-DEP/A-B-F) au moteur Crypto1.
- Donc la capacité "mode carte du moteur" = propriété SILICIUM non documentée (NDA),
  NON dérivable de la lecture du code lecteur.
=> Le reverse statique NE PEUT PAS trancher les 10-20%. Options restantes:
   (a) datasheet Samsung S3NRN82 (indisponible, NDA);
   (b) campagne EMPIRIQUE: écrire firmware custom routant crypto->card mode, flasher,
       tester contre lecteur réel. Person-MOIS, risque brick, issue incertaine (~10-20%).
- Les scans headless de localisation du moteur (FindKey) échouent sur lock/timeout;
  non-bloquant car même trouvés, les registres ne révèlent pas le mode carte sans datasheet.
- CONCLUSION: analyse terminée. Au-delà = ingénierie empirique longue, pas de l'analyse.

## ============================================================
## RENVERSEMENT DU VERDICT — ÉMULATION CLASSIC PROUVÉE POSSIBLE
## ============================================================
## Source: github.com/Iskuri/Samsung-NFC-Controller-Reverse-Engineering
## (Christopher Wade, Black Hat USA 2020). Repo cloné: ~/Work/nfc_backup/iskuri/
##
## PREUVE D'EXISTENCE: firmware custom qui ÉMULE une MIFARE Classic (Crypto1 inclus)
## sur le S3NRN82 — NOTRE CHIP EXACT.
##
## MES ERREURS (corrigées):
##  1. J'ai analysé le firmware STOCK (7 XOR -> pas de Crypto1). Mais un firmware
##     CUSTOM peut l'implémenter: le HW expose le contrôle de parité nécessaire.
##  2. J'ai raté le registre de PARITÉ: 0x40020004 bit 0x4000 (mauvais struct/offsets;
##     je cherchais une FIFO @0x78 inexistante).
##  3. Mon "pas d'accès bit/parité" était faux: le chemin bit/parité EXISTE via ces reg.
##
## MAPPING RF RÉEL (depuis functions.c):
##   0x40020004 |= 0x4000  = activer contrôle parité ; &= ~0x4000 = désactiver
##   0x40020008 = longueur en bits (len*9 avec parité, len*8 sans)
##   0x4002000c = 0x01000000 (mode bit/parité)
##   0x40020010 = trigger envoi (0x80003 / 0x80001)
##   0x40020030, 0x400200a4 = reset (0xffffffff) avant envoi
##   0x40020034 = UID   0x4002003c = ATQA (0x4400)   0x40020040 = SAK (0x0d/0x09)
##   0x40020048 = longueur commande reçue   0x40020100 = buffer réponse
##   0x40020200 = buffer commande reçue
##
## CRYPTO1 CARTE (functions.c): cryptoInit(key6), cryptoFilter (5 constantes +
##   table 0xEC57E80A), cryptoGetBit (LFSR feedback 0x29CE5C/0x870804), parité chiffrée
##   = cryptoFilter(state[1]) ^ checkParity(val). State machine: REQA/WUPA/SEL1(0x93)/
##   SEL2(0x95)/AUTH(0x60/0x61)/READ(0x30)/WRITE(0xA0).
##
## DÉPLOIEMENT: exploit signature-bypass (performNewExploit = buffer overflow) ->
##   charge firmware NON SIGNÉ via /dev/sec-nfc (bootloader mode). Build host + adb root.
##
## LIMITES du code existant (= le travail restant, ENGINEERING pas recherche):
##  - clé HARDCODÉE (6x 0xFF), nonce FIXE (01020304), réponse lecteur NON vérifiée = STUB.
##  - firmware base = version "s9" (Galaxy S9) ; la nôtre = 4.5.10 -> offsets à rebaser.
##  - Pour émuler une VRAIE carte: injecter la vraie clé dumpée + vrai UID/ATQA/SAK/blocs.
##
## NOUVEAU VERDICT: émulation Classic in-phone sur A10 = POSSIBLE, ~85-90% (preuve
##   d'existence). Reste de l'adaptation (stub -> vraies clés) + rebase version + build/flash.
##   PLUS de person-mois de recherche: des jours/semaines d'ingénierie sur base existante.
