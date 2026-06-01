# Lab 19 - Exploitation Android de Snake.apk

Ce dépôt présente la résolution du lab **Snake.apk**, une application Android volontairement vulnérable. L'objectif est d'analyser ses protections, de contourner la détection de root, puis de déclencher le chargement d'un payload YAML afin de récupérer le flag dans les logs Android.

> Ce travail est réalisé dans un cadre pédagogique, sur une application de lab prévue pour l'analyse et l'exploitation contrôlée.

## Objectifs

- comprendre le fonctionnement général de l'APK avec une analyse statique ;
- identifier les contrôles de sécurité présents dans `MainActivity` ;
- neutraliser la détection de root par un patch Smali ;
- exploiter la désérialisation SnakeYAML avec un fichier YAML contrôlé ;
- lancer l'application avec l'extra Intent attendu ;
- consulter `logcat` pour retrouver le résultat généré par la librairie native.

## Outils utilisés

| Outil | Rôle |
| --- | --- |
| Jadx-GUI | Lecture du code Java décompilé |
| apktool | Décompilation et recompilation de l'APK |
| VS Code | Modification du code Smali |
| adb | Installation, permissions, Intent et transfert de fichiers |
| Android Emulator | Environnement d'exécution |
| logcat | Consultation des logs Android |
| PowerShell | Filtrage des sorties et exécution des commandes |

## Analyse de l'application

L'analyse statique met en évidence le package principal `com.pwnsec.snake`. Deux classes sont particulièrement importantes pour la résolution :

- `MainActivity`, qui orchestre le démarrage de l'application et effectue plusieurs vérifications de sécurité ;
- `BigBoss`, qui reçoit une chaîne depuis le payload YAML et appelle ensuite une fonction native.

Dans `MainActivity`, l'application charge la librairie native `snake` puis exécute plusieurs contrôles liés au root. Parmi les méthodes repérées, on retrouve notamment :

```java
checkForDangerousBinaries()
checkForRootManagementApps()
checkForRootShell()
checkForWritableSystem()
isDeviceRooted()
```

La méthode `isDeviceRooted()` agrège ces contrôles. Si au moins une vérification retourne `true`, l'application considère que l'environnement n'est pas sûr et se ferme avec `finish()` puis `System.exit(0)`.

<p align="center">
  <img src="assets/screenshots/01-analyse-jadx-payload.png" alt="Analyse statique dans Jadx et préparation du payload" width="850">
</p>

## Contournement de la détection root

La première étape pratique consiste à décompiler l'APK :

```powershell
java -jar "C:\Users\Simo\Downloads\apktool.jar" d Snake.apk -o snake_smali
```

Dans le dossier généré, la méthode `isDeviceRooted` est remplacée par un retour direct à `false`. Au lieu de laisser l'application exécuter tous les tests de root, le patch force le résultat à `0x0`.

```smali
.method public static isDeviceRooted(Landroid/content/Context;)Z
    .locals 1

    const/4 v0, 0x0
    return v0
.end method
```

Ce changement empêche l'application de quitter immédiatement sur un émulateur rooté ou considéré comme risqué.

## Recompilation, signature et installation

Après modification du Smali, l'APK est reconstruit :

```powershell
java -jar "C:\Users\Simo\Downloads\apktool.jar" b snake_smali -o snake_patched_unsigned.apk
```

L'APK recompilé doit ensuite être signé avant installation. Une fois la version précédente supprimée, la version patchée est installée sur l'émulateur :

```powershell
adb uninstall com.pwnsec.snake
adb install snake_patched_unsigned-aligned-debugSigned.apk
```

<p align="center">
  <img src="assets/screenshots/05-recompilation-apktool.png" alt="Recompilation de l'APK avec apktool" width="850">
</p>

<p align="center">
  <img src="assets/screenshots/06-installation-apk.png" alt="Installation de l'APK patché avec adb" width="850">
</p>

## Analyse de BigBoss et payload YAML

La classe `BigBoss` contient la partie intéressante du challenge. Son constructeur accepte une chaîne de caractères. Lorsque cette chaîne correspond à la valeur attendue, l'application appelle la fonction native `stringFromJNI()`, puis convertit le résultat hexadécimal en ASCII avant de l'écrire dans les logs.

Le payload YAML exploite la désérialisation SnakeYAML pour instancier directement `com.pwnsec.snake.BigBoss` avec le bon argument :

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

Le fichier est nommé `Skull_Face.yml`, puis placé dans le dossier lu par l'application :

```powershell
adb shell mkdir -p /sdcard/snake
adb push Skull_Face.yml /sdcard/snake/Skull_Face.yml
adb shell ls -l /sdcard/snake/
```

L'application a aussi besoin de l'accès en lecture au stockage externe :

```powershell
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
```

<p align="center">
  <img src="assets/screenshots/03-push-yaml-et-build.png" alt="Transfert du payload YAML et recompilation" width="850">
</p>

<p align="center">
  <img src="assets/screenshots/04-verification-yaml.png" alt="Vérification du fichier YAML dans /sdcard/snake" width="850">
</p>

## Lancement avec l'Intent attendu

Le démarrage normal ne suffit pas : l'application vérifie aussi la présence d'un extra Intent nommé `SNAKE`. La valeur attendue est `BigBoss`.

```powershell
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
```

Lorsque le patch root, le payload YAML et l'Intent sont correctement préparés, l'application affiche l'écran suivant :

<p align="center">
  <img src="assets/screenshots/08-application-lancee.png" alt="Application Snake démarrée après contournement" width="420">
</p>

Le message `Here's to you Boss 1932-1995` confirme que l'application ne s'arrête plus au démarrage.

## Récupération du résultat avec logcat

Le flag n'est pas affiché dans l'interface. Il est écrit dans les logs Android par la classe `BigBoss`. Le filtrage peut se faire sur `PWNSEC` ou directement sur le tag `BigBoss` :

```powershell
adb logcat | Select-String -Pattern "PWNSEC"
adb logcat | Select-String -Pattern "BigBoss"
```

<p align="center">
  <img src="assets/screenshots/07-logcat-filtrage.png" alt="Filtrage logcat pendant l'exécution" width="850">
</p>

## Résumé de la chaîne d'exploitation

1. Ouvrir l'APK dans Jadx-GUI pour repérer `MainActivity` et `BigBoss`.
2. Décompiler l'APK avec `apktool`.
3. Modifier `isDeviceRooted()` pour retourner `false`.
4. Recompiler et signer l'APK patché.
5. Installer la version modifiée sur l'émulateur.
6. Créer `Skull_Face.yml` avec l'objet `BigBoss`.
7. Copier le fichier dans `/sdcard/snake/`.
8. Démarrer l'application avec `-e SNAKE BigBoss`.
9. Lire le flag dans `logcat`.

## Captures complémentaires

<p align="center">
  <img src="assets/screenshots/02-build-install-logcat.png" alt="Vue globale build installation et logcat" width="850">
</p>

## Conclusion

Ce lab montre comment une application Android peut combiner plusieurs protections simples : détection de root, contrôle d'Intent, lecture depuis le stockage externe, désérialisation YAML et appel JNI. La résolution repose sur deux idées principales : neutraliser le blocage local dans le Smali, puis fournir à SnakeYAML un objet spécialement construit pour atteindre la classe `BigBoss` et déclencher la génération du résultat dans les logs.
