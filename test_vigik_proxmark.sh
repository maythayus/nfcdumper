#!/bin/bash
# Test complet de l'émulateur Vigik avec Proxmark

echo "=== TEST ÉMULATEUR VIGIK ==="
echo ""

# Vérifier que Proxmark est compilé
if [ -f "/home/maythayus/proxmark3-v5/program/pm3" ]; then
    echo "✅ Proxmark compilé : /home/maythayus/proxmark3-v5/program/pm3"
elif [ -f "/home/maythayus/proxmark3/client/program/pm3" ]; then
    echo "✅ Proxmark compilé : /home/maythayus/proxmark3/client/program/pm3"
else
    echo "⚠️ Proxmark non compilé - utiliser le script Python ou compiler avec flag"
fi

echo ""
echo "=== ÉTAPE 1 : Lancer Proxmark ==="
echo "Lancement de proxmark3 (mode NFC-HF)..."
echo "Type 'exit' pour quitter"
echo ""
echo "Proxmark en arrière-plan (Ctrl+C pour arrêter)"

# Lancer proxmark en arrière-plan
/home/maythayus/proxmark3-v5/program/pm3 &
PM3_PID=$!

echo ""
echo "=== ÉTAPE 2 : Tester l'UID ==="
echo "Commande : hf nfcauthent"
sleep 2
echo "Saisir : hf nfcauthent"

echo ""
echo "=== ÉTAPE 3 : Lire les blocs MIFARE Classic ==="
echo "Commandes : hf mfclassic read <bloc>"
for i in {1..16}; do
    echo "Bloc $i : hf mfclassic read $i"
done

echo ""
echo "=== ÉTAPE 4 : Commandes SELECT ==="
echo "Commandes : hf mfclassic select 0x$((RANDOM % 256))"
echo "(Les commandes SELECT avec K_A doivent fonctionner)"

echo ""
echo "=== FIN DU TEST ==="
