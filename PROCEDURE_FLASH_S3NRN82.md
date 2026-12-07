# Procédure de flash — contrôleur NFC Samsung S3NRN82 (SM-A105FN)
# Recherche sur appareil personnel. Risque de brick FAIBLE mais NON NUL.
# Rédigé pour un A10 rooté Magisk, bootloader déverrouillé.

## 0. AVANT TOUT — sauvegardes durables (déjà faites)
    ~/Work/nfc_backup/sec_s3nrn82_firmware.ORIGINAL.bin   sha256 4593cdce...
    ~/Work/nfc_backup/sec_s3nrn82_rfreg.ORIGINAL.bin      sha256 cfec1a53...
  -> en garder une copie HORS machine (clé USB). C'est la voie de retour.

## 1. FAITS ÉTABLIS (base de la procédure)
  - Firmware NON chiffré (entropie 6,8). Modifiable en principe.
  - Vérif HAL = SHA + memcmp, AUCUNE signature à clé publique.
  - Bootloader en ROM, joignable à chaque ouverture NFC (v82.00.01.00) -> reflash toujours possible.
  - FW_FILE   : /vendor/firmware/nfc/sec_s3nrn82_firmware.bin
  - RF_FILE   : /vendor/etc/nfc/sec_s3nrn82_rfreg.bin
  - Conf      : /vendor/etc/libnfc-sec-vendor.conf (FW_UPDATE_MODE=0)
  - Champ version : offset 0x10 du .bin (octets 45 00 0a -> "45.0.10")
  - Driver    : /dev/sec-nfc   | HAL: sec.android.hardware.nfc@1.2-service
  - resetprop : /vendor/bin/resetprop (contourne SELinux pour les props)

## 2. CONSTRUIRE L'IMAGE MODIFIÉE (sur PC)
  cp sec_s3nrn82_firmware.ORIGINAL.bin fw_test.bin
  # bump minimal du build (0x12: 0x0a -> 0x0b), code inchangé :
  printf '\x0b' | dd of=fw_test.bin bs=1 seek=$((0x12)) count=1 conv=notrunc
  # ⚠️ SI un hash est stocké dans l'image, ce bump sera REJETÉ ("HASH check").
  #    -> dans ce cas : localiser le champ hash, recalculer SHA, le réécrire.
  #    (indéterminé à ce stade : à élucider en statique AVANT de compter dessus)

## 3. POSER L'IMAGE (bind-mount RÉVERSIBLE, pas de modif de partition)
  adb push fw_test.bin /data/local/tmp/fw_test.bin
  adb shell su -c 'mount -o bind /data/local/tmp/fw_test.bin \
      /vendor/firmware/nfc/sec_s3nrn82_firmware.bin'
  # vérifier : adb shell su -c 'sha256sum /vendor/firmware/nfc/sec_s3nrn82_firmware.bin'

## 4. DÉCLENCHER LE FLASH  ⚠️ ÉTAPE INCERTAINE — NE PAS DEVINER
  # Au step 1, version différente n'a PAS suffi. Le vrai déclencheur reste à
  # confirmer par reverse. Candidats, par ordre de sûreté :
  #  (a) resetprop (contexte init) :
  #        adb shell su -c 'resetprop nfc.fw.dfl 1'   # valeur à confirmer
  #  (b) FW_UPDATE_MODE forcé via overlay de la conf (valeur "force" à confirmer)
  #  (c) version bumpée + FW_UPDATE_MODE=differ
  # >>> N'EXÉCUTER le flash qu'une fois le mécanisme ÉLUCIDÉ, pas sur un essai. <<<
  # Cycle NFC pour lancer la vérif :
  adb shell su -c 'svc nfc disable; sleep 3; svc nfc enable'

## 5. OBSERVER (en direct, autre terminal)
  adb shell su -c 'logcat -b all | grep -iE "FW_UPDATE|SecHAL|F/W|HASH|bootloader|DATA_RSP"'
  # SUCCÈS attendu : FW_UPDATE_STATUS_START ... COMPLETED, puis NFC READY
  # ÉCHEC hash    : log "HASH check" / abort  -> l'image a un hash à recalculer
  # (dmesg driver : adb shell su -c 'dmesg | grep sec_nfc')

## 6. VÉRIFIER
  adb shell getprop nfc.fw.ver          # si version bumpée visible -> octets modifiés reçus par le chip
  # tester un tag NFC quelconque -> le NFC doit fonctionner

## 7. RESTAURER (toujours faire en fin de test)
  adb shell su -c 'umount /vendor/firmware/nfc/sec_s3nrn82_firmware.bin'  # retire l'overlay
  adb shell su -c 'svc nfc disable; sleep 2; svc nfc enable'              # recharge l'original
  # ou simplement : reboot (le HAL reflashe l'original au boot si besoin)

## 8. RÉCUPÉRATION (si le NFC ne remonte pas)
  - reboot : le HAL reflashe /vendor/firmware/nfc/...ORIGINAL au boot.
  - si KO : restaurer les .ORIGINAL.bin, reboot.
  - dernier recours : reflash stock ROM Samsung via Odin.
  - le bootloader ROM étant toujours joignable, le chip reste reflashable.

## RISQUE
  Code identique (bump version seul) + mount réversible + bootloader ROM = risque faible.
  NON garanti à 100 %. Appareil de test uniquement.

## LIMITE
  Ceci ne valide QUE le canal de flash. L'émulation MIFARE Classic exige ensuite :
  reverse de ~150 Ko de microcode + implémentation Crypto1 + un front-end RF qui
  supporte le mode carte Classic (inconnu, probablement non). Projet pluriannuel.
