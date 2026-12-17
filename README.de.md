# Adblocker Shield

[English](README.md) · **Deutsch**

Ein **DNS-Werbeblocker im Pi-hole-Stil**, der auf einem **klassischen ESP32** (DevKit / WROOM, 4 MB Flash) läuft – *ohne PSRAM*.
Unterstützt wird das Target `esp32dev`; der ESP8266 wird nicht mehr unterstützt.

Der Kniff, den die meisten übersehen: Die Blockliste muss nicht im RAM liegen. Die
Domains werden als **40-Bit-Hashes im Flash** abgelegt (3 Byte pro Eintrag plus eine
Bucket-Tabelle) und per Bucket-Lookup durchsucht. Über 140.000 Domains passen in ca.
0,6 MB Flash und werden in ca. 10 ms gefunden – bei **ca. 50 KB RAM**.

```
Anfrage ──▶ Domain extrahieren ──▶ FNV-1a-Hash (+ übergeordnete Suffixe)
        ──▶ Bucket-Lookup in der Hash-Tabelle im Flash
             ├─ Treffer ──▶ Antwort 0.0.0.0   (Sinkhole)
             └─ kein Treffer ──▶ an Upstream-Resolver weiterleiten, Antwort zurückgeben
```

Der ESP32 sitzt **nur im DNS-Pfad**: Die eigentlichen Web-Aufrufe (HTTP/HTTPS) laufen weiterhin direkt zwischen Client und Router, der ESP32 sieht nur die kleinen DNS-Pakete (UDP, meist unter 100 Byte).

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant E as ESP32 (DNS Shield)
    participant U as Upstream-DNS (z. B. Quad9)
    participant R as Router
    participant W as Webserver

    C->>E: DNS-Anfrage: "ads.example.com"?
    alt Domain steht in der Blockliste
        E-->>C: 0.0.0.0 (Sinkhole)
        Note over C,W: Kein Verbindungsaufbau, die Werbung wird nie geladen
    else Antwort liegt im Cache
        E-->>C: Gespeicherte Antwort (TTL reduziert)
    else Domain erlaubt, nicht im Cache
        E->>U: Anfrage weiterleiten (neue Transaktions-ID)
        U-->>E: Antwort mit IP-Adresse
        E-->>C: Antwort an den Client (und im Cache ablegen)
    end

    opt Domain wurde aufgelöst
        C->>R: HTTP/HTTPS-Verkehr direkt zur IP
        R->>W: Weiterleitung ins Internet
        W-->>C: Webseite (am ESP32 vorbei)
    end
```

## Warum das interessant ist

Die meisten ESP32-DNS-Sinkholes laden die Blockliste (Domain-*Strings*) in den RAM und
brauchen deshalb PSRAM. Dieses Projekt speichert stattdessen **40-Bit-Hashes im Flash**.
Die oberen 16 Bit wählen einen Bucket aus, nur die unteren 24 Bit (3 Byte) stehen pro
Eintrag in der Datei; dazu kommt eine feste Bucket-Tabelle von ca. 192 KB:

| | Strings im RAM | dieser Ansatz (Hashes im Flash) |
|---|---|---|
| Hardware | ESP32 + PSRAM | ESP32, kein PSRAM |
| 141k Domains | ca. 2,5 MB RAM | **0,62 MB Flash** |
| RAM-Verbrauch | der größte Teil | **ca. 50 KB** |
| Lookup | String-Vergleich | 2 Flash-Lesezugriffe (Bucket-Tabelle, Bucket-Einträge) |
| Kollisionen | n/a | 0 bei 141k (1 bei 537k) |

**Warum 40 Bit?** Das ist der beste Kompromiss für dieses Flash-Budget. Kollisionen
folgen der Geburtstagsschranke – bei 141k Domains sind es ca. 0, bei 537k etwa 1 (eine
unglückliche Domain wird zu Unrecht blockiert). 32 Bit würden ein Drittel der
Eintragsdaten sparen, aber ca. 7 Kollisionen bei 250k verursachen; 64 Bit verschwenden
3 Byte pro Domain, um ein Problem zu lösen, das Du nicht hast.

**Dateiformat (v2):** 16-Byte-Header (Magic `ADBL`, Version, Eintragsanzahl, CRC32),
Bucket-Tabelle, Einträge. Gegenüber dem früheren flachen 5-Byte-Format ist die Datei ab
ca. 98k Einträgen kleiner: bei der Standardliste (ca. 112k) nur geringfügig, bei 250k ca.
24 %, bei 537k ca. 33 %. Die Spezifikation steht im Kopf von `tools/build_blocklist.py`.
Alte Dateien im 5-Byte-Format liest die Firmware nicht mehr (siehe unten).

Der Ansatz skaliert mit der Flash-Größe: Mehr Flash fasst proportional mehr Hashes, und
Hashes im Flash schlagen Strings im PSRAM praktisch überall.

## Hardware

- Klassischer **ESP32** (DevKit / WROOM, 4 MB Flash, **kein PSRAM nötig**): `pio run -e esp32dev -t upload` und `pio run -e esp32dev -t uploadfs`. Die Temperaturanzeige ist nicht kalibriert und daher nur ein Näherungswert.
- Versorge ihn über eine **stabile USB-Quelle** (Handy-Ladegerät oder der USB-Port des Routers).
  Billige oder wackelige USB-Netzteile können das Funkmodul beim WiFi-Senden in einen Brown-out treiben.

### Aktivitäts-LEDs (optional)

Eine rote und eine grüne LED zeigen die Anfragen in Echtzeit an. Aktiv high, je GPIO →
Vorwiderstand (ca. 330 Ω) → LED → GND:

- **GPIO 26, rot:** blockierte Anfragen und Anfragen gebannter Clients
- **GPIO 25, grün:** durchgelassene Anfragen und Antworten aus dem Cache

Jede Anfrage lässt ihre LED 40 ms leuchten (ohne den DNS-Task zu bremsen); im Leerlauf sind
beide aus, bei viel Verkehr leuchtet die LED fast dauernd. Ratenbegrenzte Anfragen leuchten
nicht. Beim Einschalten leuchten zur Kontrolle der Verdrahtung kurz nacheinander rot und grün
(je 250 ms). Pins und Pulsdauer lassen sich über `build_flags` ändern:
`-DLED_BLOCKED_PIN=26`, `-DLED_ALLOWED_PIN=25`, `-DLED_PULSE_MS=40`. Ein Pin von `-1` schaltet
die jeweilige LED ab. Die Umgebungen mit und ohne LEDs stehen in der Tabelle unter [Build-Varianten](#build-varianten).

### Build-Varianten

LEDs und Display sind unabhängig voneinander wählbar, je Kombination gibt es eine Umgebung:

| Umgebung            | LEDs | OLED |
|---------------------|------|------|
| `esp32dev` (Standard) | nein | nein |
| `esp32dev-led`      | ja   | nein |
| `esp32dev-oled`     | nein | ja   |
| `esp32dev-led-oled` | ja   | ja   |

```bash
pio run -e <umgebung> -t upload
```

### Status-Display (optional)

Ein **SSD1306-OLED mit 128×32 Pixeln** (I²C) zeigt ohne Browser den Zustand des Geräts:

```
192.168.1.42
Blk 12.3k Ok 987.6k
Blocked 1%  -62dBm
Up 3d04h 141.2k dom
```

Zeilen: IP-Adresse (dort liegt das Dashboard), blockierte und erlaubte Anfragen, Anteil der
blockierten Anfragen mit WLAN-Signalstärke, und zuletzt der Zustand (`PAUSED 31m left`,
`NO BLOCKLIST` oder Uptime mit Listengröße). Die Anzeige wird einmal pro Sekunde in der
Arduino-`loop()` aktualisiert, der DNS-Task bleibt unberührt.

Verdrahtung: `VCC` → 3V3, `GND` → GND, `SDA` → GPIO 21, `SCL` → GPIO 22. Gebaut und geflasht wird
mit einer eigenen Umgebung (die Standard-Umgebung enthält keinen Display-Code), siehe
[Build-Varianten](#build-varianten), z. B. `pio run -e esp32dev-led-oled -t upload`.

Anpassen per `build_flags`: `-DOLED_ADDR=0x3D` (andere I²C-Adresse), `-DOLED_SDA=..` / `-DOLED_SCL=..`
(andere Pins) und `-DOLED_TIMEOUT_S=600` (Display nach 10 Minuten abschalten, die BOOT-Taste weckt es).
Ohne Timeout bleibt es dauernd an; der Text rutscht dann jede Minute um ein paar Pixel, um das
Einbrennen zu verringern.

### Größere Listen

Es gibt nichts anzupassen: Die 65.536 Buckets sind fest im Format verankert. Ein Bucket mit
bis zu `MAX_RANGE` (256) Einträgen wird in einem Rutsch gelesen und gescannt; ein größerer
(bei der Standardliste hat der Durchschnitt ca. 2 Einträge) wird per Binärsuche im Flash
durchsucht. Es werden also keine Hashes übersehen. Die Obergrenze des Formats sind
16,7 Mio. Einträge (24-Bit-Offsets); praktisch begrenzt der Flash früher.

## Build & Flash (PlatformIO)

Einmal per USB flashen, dann läuft es – danach werden **Firmware und Blockliste per WiFi aktualisiert** (siehe unten).

> ⚠️ Verwende ein **aktuelles PlatformIO** – den mitgelieferten Core der VSCode-PlatformIO-Extension
> oder `pip install -U platformio` in einem venv. Das Distro-/apt-Paket `platformio` (z. B. 4.3.4) ist
> zu alt und scheitert mit `AttributeError: ... 'resultcallback'` (Issue #4). Die Plattform-Version ist
> in `platformio.ini` festgepinnt (neuere Versionen erzeugten ein größeres Image, das den OTA-Slot überlaufen kann).

```bash
# 1. Secrets-Vorlage kopieren (in .gitignore, bleibt lokal) und bearbeiten:
#    - WIFI_SSID / WIFI_PASS sind optional – lass die Platzhalter stehen und nutze
#      stattdessen das Setup-Portal auf dem Gerät (siehe unten).
#    - WEB_USER / WEB_PASS / OTA_PASS sind NICHT optional: Sie schützen die
#      zustandsändernden Endpunkte des Dashboards (/ban, /addblock, /upload, /update,
#      /setupdate, /forgetwifi) und das Netzwerk-OTA. Wähle echte Werte – früher waren
#      diese für jeden im LAN offen.
cp src/secrets.example.h src/secrets.h
#    danach src/secrets.h bearbeiten

#    Der Produktname im Dashboard und auf der Setup-Seite ist BRAND_NAME in
#    platformio.ini (build_flags).

# 2. Die Hash-Tabelle der Blockliste (Standard = StevenBlack Base + Hagezi Light, ca. 100k Einträge,
#    WhatsApp/Social-sicher) wird von Schritt 3 automatisch gebaut, wenn
#    data/blocklist.bin fehlt. Lösche die Datei, um neu zu bauen, ändere
#    custom_blocklist_sources in platformio.ini, um die Listen zu wechseln, oder baue sie von Hand:
python3 tools/build_blocklist.py data/blocklist.bin

# 3. Firmware + Blocklisten-Dateisystem flashen (der einzige USB-Flash)
pio run -t upload
pio run -t uploadfs

# 4. Boot beobachten, IP notieren / Dashboard öffnen
pio device monitor          # -> http://adblocker.local
```

### Eigene Blocklisten

`build_blocklist.py OUT.bin [SOURCE ...]` akzeptiert beliebige Mischungen aus URLs und
lokalen Dateien in diesen Formaten:

- **Hosts-Dateien** – `0.0.0.0 ads.example.com tracker.example.com` (alle Domains der Zeile werden übernommen)
- **Einfache Domainlisten** – eine Domain pro Zeile
- **AdGuard-/Adblock-Basisregeln** – `||ads.example.com^` blockt, `@@||ok.example.com^`
  entfernt eine Domain (z. B. um eine AdGuard-Home-Allowlist zu spiegeln)

Eine blockierte Domain blockiert auch ihre Subdomains. Regeln, die eine DNS-Hash-Liste
nicht abbilden kann (Regex, Wildcards, `$`-Modifier, kosmetische `##`-Regeln), werden
übersprungen und gezählt. Eine `@@`-Regel hebt nur genau diesen Eintrag auf – eine
Subdomain lässt sich damit nicht aus einer blockierten Parent-Domain herauslösen. Lässt
sich eine Quelle nicht herunterladen, bricht der Build ab, statt stillschweigend eine
kleinere Liste zu erzeugen (mit `--allow-missing` übersteuerbar).

### WiFi-Einrichtung (ohne erneutes Flashen)

Kann sich das Gerät nicht verbinden (oder hast Du `secrets.h` nie gesetzt), startet es
einen offenen Access Point **`Adblocker-XXXX`** mit Captive Portal – per Handy beitreten,
Netzwerk wählen, Passwort eingeben, fertig. Um es später in ein anderes Netzwerk zu
bringen: im Dashboard auf **WLAN vergessen** klicken oder beim Einschalten die
**BOOT**-Taste gedrückt halten, dann erscheint das Setup-Portal wieder.
(`/forgetwifi` erfordert jetzt Authentifizierung und ist keine einfache URL mehr, die Du
aufrufen kannst – siehe Abschnitt Sicherheit.)

Das Setup-Portal und das Dashboard gibt es auf **Deutsch und Englisch**. Die Sprache folgt
dem Browser; das Dashboard hat zusätzlich einen DE/EN-Umschalter im Kopfbereich (die Wahl
wird im Browser gespeichert).

Der Setup-AP sendet immer mit 8,5 dBm. Um die Sendeleistung der Station festzulegen (nur
ESP32), baue z. B. mit `-DWIFI_TX_POWER=WIFI_POWER_8_5dBm` in `build_flags`.

## Over-the-Air-Updates (kein USB mehr)

Das Dashboard unter **http://adblocker.local** erledigt alles:

- **Blockliste** – lade eine frisch gebaute `blocklist.bin` unter *Blockliste → Manueller Upload* hoch,
  oder trage unter *Automatische Aktualisierung* eine URL ein, dann holt das Gerät eine fertige
  `blocklist.bin` nach Zeitplan.
- **Firmware** – lade `.pio/build/esp32dev/firmware.bin` unter *System → Firmware-Update*
  hoch; das Gerät prüft sie und startet in das neue Image. Oder per CLI über WiFi:
  ```bash
  pio run -t upload --upload-port adblocker.local --upload-protocol espota
  ```

**Kompromiss bei 4 MB Flash:** Firmware-OTA braucht *zwei* App-Slots, wodurch ca. 1,3 MB für
die Blockliste bleiben (**max. ca. 370k Domains** im 3-Byte-Format, vorher ca. 250k; ein
rechnerischer Wert, ohne LittleFS-Overhead und ohne Platz für das parallele Hochladen
einer neuen Liste). Die aggressive „Ultimate“-Liste mit 537k Einträgen passt nur in die
Partitionstabelle mit einer App (kein Firmware-OTA). Den Kompromiss legst Du in
`partitions.csv` fest.

**Umstieg vom alten 5-Byte-Format:** Ein Firmware-Update ändert das Dateisystem nicht. Ein
Gerät mit alter `blocklist.bin` leitet danach alles ohne Blockieren weiter und meldet das
über die serielle Konsole, bis Du eine neue Liste hochlädst oder abrufen lässt. Eine alte
`data/blocklist.bin` im Projekt stoppt `pio run -t uploadfs` mit einer Fehlermeldung;
lösche sie, dann wird sie neu gebaut. Hochgeladene oder abgerufene Dateien werden auf Header,
Größe, Bucket-Tabelle und CRC32 geprüft; alte Dateien werden abgelehnt.

**Namensauflösung beim Abruf:** Der Abruf einer Remote-URL löst Hostnamen über die im Dashboard
eingestellten Upstream-Resolver auf, nicht über den DHCP-DNS des Routers. Manche Router
beantworten DNS-Anfragen gar nicht (dann scheiterte der Abruf mit `HTTP -1`). Bei einem Fehler
zeigt „Letztes Ergebnis“ den Grund im Klartext, die serielle Konsole zusätzlich freien Heap und die
verwendeten DNS-Server.

### Blockliste automatisch veröffentlichen (GitHub Actions)

`.github/workflows/blocklist.yml` baut die Standardliste jeden Montag (und auf Abruf unter
*Actions → blocklist → Run workflow*) und legt sie als Asset eines laufenden Releases mit dem
Tag `blocklist` ab. Trage im Dashboard unter *Automatische Aktualisierung* diese URL ein:

```
https://github.com/<owner>/<repo>/releases/download/blocklist/blocklist.bin
```

Starte den Workflow beim ersten Mal von Hand, damit die Datei existiert. Der Workflow
veröffentlicht nur, wenn die Liste v2 ist, mindestens 50.000 Einträge hat und höchstens
680.000 Bytes groß ist (so viel kann das Dateisystem beim Austausch sicher doppelt halten;
die Grenze steht im Workflow). GitHub pausiert geplante Workflows nach 60 Tagen ohne Aktivität
im Repository.

## Sicherheit

Die Dashboard-Seite selbst (`/`) ist offen, aber `/stats.json` (Client-IPs und MACs sind
personenbezogene Daten) und jeder zustandsändernde Endpunkt erfordern **HTTP Basic Auth**
(`WEB_USER`/`WEB_PASS` aus `secrets.h`). Der Browser fragt die Zugangsdaten einmal beim
Laden des Dashboards ab. Zustandsändernde Endpunkte:

- `/ban`, `/addblock`, `/unblock`, `/forgetwifi`, `/restart`
- `/upload`, `/update` (Blockliste und Firmware-OTA)
- `/setupdate`, `/fetchnow`

Netzwerk-OTA (`ArduinoOTA`, z. B. `pio run -t upload --upload-port adblocker.local
--upload-protocol espota`) erfordert `OTA_PASS` aus derselben Datei.

Ohne diesen Schutz könnte jeder, der das Gerät im LAN erreicht, es mit beliebiger
Firmware neu flashen oder die Blockliste ohne Zugangsdaten überschreiben – relevant, weil
das Gerät im Pfad jeder DNS-Anfrage Deines Netzwerks sitzt. Eigene gesperrte Domainnamen
werden außerdem vor der Darstellung im Dashboard HTML-escaped. Das schließt einen
Stored-XSS-Pfad, bei dem ein Domain-String mit Markup (über `/addblock` hinzugefügt)
sonst im Browser des Betrachters ausgeführt würde.

**Basic Auth ist hier eine Kontrolle an der LAN-Vertrauensgrenze, keine Verschlüsselung.**
Alles läuft über unverschlüsseltes HTTP auf Port 80 – dieser Chip hat kein realistisches
Budget für einen TLS-Server. Basic-Auth-Zugangsdaten sind Base64 (nicht verschlüsselt) und
werden bei jeder authentifizierten Anfrage mitgesendet; wer Deinen LAN-Verkehr bereits
mitlesen kann (offenes/Gast-WiFi, ARP-Spoofing), kann sie direkt ablesen. Das schützt
gegen den üblichen Fall – ein anderes Gerät im Netzwerk, das die API ganz ohne
Zugangsdaten anspricht, oder ein Browser-Tab, der sie per CSRF ansteuert – nicht gegen
einen Angreifer im Netzwerkpfad.

**CSRF über gecachte Basic Auth:** Browser hängen gecachte Basic-Auth-Zugangsdaten an
*jede* weitere Anfrage an einen bereits authentifizierten Origin an – auch an solche, die
von einer völlig fremden Seite im selben Browser ausgelöst werden (z. B.
`<img src="http://adblocker.local/forgetwifi">`, ganz ohne JS). Damit könnte jede Webseite
die API unbemerkt steuern, sobald Du Dich einmal im Dashboard angemeldet hast – egal, wer
sonst im LAN ist. Jeder oben genannte verändernde Endpunkt verlangt daher zusätzlich einen
eigenen `X-Requested-With`-Header, den ein einfaches `<img>`/automatisch abgesendetes
`<form>` nicht setzen kann (nur ein Same-Origin-`fetch()`, wie ihn das JS des Dashboards
verwendet). Deshalb ist `/forgetwifi` keine einfache URL mehr, die Du direkt aufrufen
kannst; nutze stattdessen den Button im Dashboard.

**Standard-Zugangsdaten:** Stehen in `secrets.h` noch die Platzhalter
`CHANGE_ME_WEB_PASSWORD` / `CHANGE_ME_OTA_PASSWORD` aus `secrets.example.h`, bootet das
Gerät mit einem „Passwort“, das öffentlich ist (es steht in der Beispieldatei dieses
Repos). Die Firmware gibt dann eine Warnung über die serielle Schnittstelle aus und zeigt
ein Banner im Dashboard. Mit dem Platzhalter-`WEB_PASS` sind alle zustandsändernden
Web-Endpunkte (inkl. `/upload` und `/update`) **gesperrt** und antworten mit `403`, bis Du
in `secrets.h` einen echten Wert setzt und neu flashst. DNS funktioniert weiterhin.
`ArduinoOTA` wird so nicht gesperrt: Es startet auch mit dem Platzhalter-`OTA_PASS`, setze
also auch diesen.

**Remote-Update der Blockliste ist nicht authentifiziert:** Der Abruf prüft das
TLS-Zertifikat nicht (`setInsecure()`) und akzeptiert auch `http://`. Wer im Netzwerkpfad
zwischen Gerät und Quelle sitzt, kann eine Liste unterschieben, die nichts blockiert oder
legitime Domains sperrt. Die CRC32 im Dateiformat schützt nur vor Übertragungsfehlern, nicht
vor Manipulation. Firmware flashen kann er so nicht (das erfordert Login bzw. `OTA_PASS`).
Nutze die Funktion nur in einem Netzwerk, dem Du vertraust, oder lade die Liste stattdessen
manuell über das Dashboard hoch.

**Login-Drosselung:** 5 falsche Dashboard-Logins in Folge von einer IP sperren diese IP
für 60 s (HTTP 429). Eine Anfrage ohne Zugangsdaten (der erste Versuch des Browsers vor
dem Login-Prompt) zählt nicht.

Vorerst nicht abgedeckt: Der Access Point des WiFi-Setup-Portals (`Adblocker-XXXX`) ist
bewusst offen (unverschlüsselt), weil man ihn ohne vorheriges Passwort beitreten können
muss. Das echte WiFi-Passwort, das Du im Portal eingibst, ist nur so sicher wie diese
lokale Funkstrecke während des kurzen Setup-Fensters.

## Abfrage-Log

Der Tab **Protokoll** zeigt die letzten 256 Anfragen: Zeit, Client-IP, Domain und Ergebnis
(erlaubt, blockiert, aus dem Cache, gesperrter Client, ratenbegrenzt), mit einem Filter für
blockiert/erlaubt und einer Textsuche. Er ist **standardmäßig aus und nach jedem Neustart
wieder aus**. Im Tab schaltest Du ihn ein; beim Ausschalten wird er geleert, *Leeren* leert
ihn ebenfalls.

- Das Log liegt nur im RAM (ein 15-KB-Heap-Puffer, der nur existiert, solange das Logging
  an ist); in den Flash wird nichts geschrieben. `LOG_ENTRIES` (256) und `LOG_DOMAIN_LEN`
  (48, längere Domains werden gekürzt) lassen sich in `build_flags` ändern.
- `/log.json` erfordert wie `/stats.json` den Dashboard-Login; `/logcfg` (`?on=1|0`,
  `?clear=1`) erfordert Login plus den CSRF-Header.
- Domains erscheinen kleingeschrieben und ohne `www.` (der DNS-Parser normalisiert sie) und
  nur für Anfragen, die Clients tatsächlich an dieses Gerät senden; ein Browser mit
  DNS-over-HTTPS umgeht es.
- **Datenschutz:** Das Log zeigt, welcher Client welche Seite abgefragt hat. In einem
  Kunden- oder Büronetzwerk braucht das eine Rechtsgrundlage, eine Information der Nutzer
  und eine Aufbewahrungsregel; lass das vor dem Einschalten von der verantwortlichen Stelle
  prüfen.

## Home Assistant (REST)

[`homeassistant/adblocker.yaml`](homeassistant/adblocker.yaml) ist ein fertiges Home-Assistant-
Package, ohne Add-on oder eigene Integration. Es fragt `/stats.json` alle 30 s ab und legt an:

- **Schalter** `Adblocker blocking` (aus = pausiert, bis wieder aktiviert) und einen Binary
  Sensor für den aktuellen Zustand, dazu einen `problem`-Binary-Sensor, der an ist, solange
  Standard-Zugangsdaten verwendet werden
- **Sensoren:** blockierte / erlaubte Anfragen, Blocklisten-Größe, Client-Anzahl, verbleibende
  Pausenzeit, WiFi-Signal, Temperatur, freier Speicher, Uptime, Upstream-DNS, Status des
  Blocklisten-Updates sowie die Resolver-Zähler (Cache-Treffer, Upstream-Timeouts, Failovers,
  ratenbegrenzt, Nicht-LAN verworfen)
- **REST-Commands** `rest_command.adblocker_pause` (`data: {seconds: 1800}`, 0 = bis zur
  Reaktivierung) und `rest_command.adblocker_resume` für Skripte und Automationen

Die Einrichtung steht am Anfang der Datei (in `packages/` kopieren, Geräte-IP setzen,
`adblocker_user` / `adblocker_password` in `secrets.yaml` ergänzen). Das Gerät braucht ein
echtes `WEB_PASS`: Mit dem Platzhalter bleiben `/pause` und `/resume` gesperrt (403). Die
Verwendung der IP statt `adblocker.local` vermeidet mDNS-Probleme innerhalb von Home
Assistant. Dieselben Endpunkte funktionieren auch von allem anderen, z. B.
`curl -u USER:PASS -H 'X-Requested-With: adblocker' 'http://<device-ip>/pause?s=300'`.

## Zuverlässigkeit

- **Watchdog:** Die Web-/OTA-Schleife und der DNS-Task müssen sich jeweils innerhalb von
  30 s melden, sonst startet der Chip neu. Ein blockierender Download oder Upload der
  Blockliste füttert ihn weiter.
- **WiFi-Ausfall:** Bleibt das WiFi 5 Minuten lang weg, startet das Gerät neu (und fällt,
  wenn es sich weiterhin nicht verbinden kann, auf das Setup-Portal zurück).
  Im Setup-Portal startet ein bereits konfiguriertes Gerät (Zugangsdaten im Speicher oder in
  `secrets.h`) nach 3 Minuten ohne Benutzer neu und versucht das WiFi erneut; solange ein Gerät
  mit dem Portal-WLAN verbunden ist, bleibt es im Portal.
- **Neustart:** *System → Wartung → Neu starten* im Dashboard startet das Gerät neu und lädt die Seite
  danach selbst neu. DNS ist dabei einige Sekunden nicht erreichbar.
- **OTA-Rollback:** Ein per OTA geflashtes Firmware-Image (Dashboard oder `espota`) bleibt
  *pending*, bis das Gerät 60 s lang WiFi hatte. Stürzt es ab, hängt oder erreicht nie das
  WiFi, kehrt der Bootloader beim nächsten Reset zum vorherigen Image zurück. Per USB
  geflashte Images sind nicht betroffen. Das setzt voraus, dass in den vorkompilierten
  Bibliotheken des Arduino-Cores `CONFIG_APP_ROLLBACK_ENABLE` gesetzt ist (in der
  gepinnten Version der Fall).

## Verwendung

Stelle bei einem Gerät den DNS auf die IP des Geräts ein, oder füge es als **sekundären
Resolver** hinter Deinem Haupt-DNS hinzu.

Das Dashboard zeigt unter *Netzwerk → Dieses Gerät als DNS nutzen* die IP des Geräts und erklärt,
wie Du sie im DHCP Deines Routers als DNS einträgst. Behalte dort einen öffentlichen Resolver
als zweiten Eintrag, damit die Namensauflösung auch bei einem Ausfall des Geräts weiterläuft.

**Upstream-Resolver:** Erlaubte Abfragen gehen standardmäßig an Quad9. Du kannst das im
Dashboard unter **Upstream-DNS** ändern (Vorgaben, beliebige IPv4 oder „DNS des Routers“). Behalte einen öffentlichen Resolver, wenn dieses Gerät das *Backup* für einen
Pi-hole/AdGuard ist, den Dein Router verteilt, denn die Weiterleitung dorthin würde genau
dann scheitern, wenn das Backup gebraucht wird. (Aus China ist AliDNS `223.5.5.5` deutlich
schneller als Quad9; siehe #47.)

**Entscheidungsweg einer Anfrage:**

```mermaid
flowchart TD
    A([DNS-Anfrage<br/>UDP Port 53]) --> B{Quelladresse<br/>privat?}
    B -- nein --> X1([verworfen<br/>kein offener Resolver])
    B -- ja --> C{Rate-Limit<br/>überschritten?}
    C -- ja --> X2([verworfen<br/>Dashboard: Rate-limited])
    C -- nein --> D{Client gebannt oder<br/>Domain in Blockliste?}

    D -- ja --> S([Antwort 0.0.0.0<br/>rote LED])
    D -- nein --> E{Antwort im<br/>Cache?}

    E -- ja --> K([Antwort aus Cache<br/>grüne LED])
    E -- nein --> F{Client hat schon<br/>8 Anfragen offen?}

    F -- ja --> X3([verworfen<br/>Client wiederholt])
    F -- nein --> G[An Upstream senden<br/>Pending-Tabelle, max. 16 gleichzeitig<br/>nach 0,8 s zusätzlich an 2. Upstream,<br/>falls konfiguriert]
    G --> H{Antwort innerhalb<br/>von 3 s?}
    H -- nein --> X4([Timeout<br/>Client wiederholt])
    H -- ja --> I[Transaktions-ID, Question<br/>und Absender prüfen]

    I --> M[Antwort cachen<br/>max. 5 Minuten]
    M --> N([Antwort an Client<br/>grüne LED])
```

**So funktioniert die Weiterleitung:** Erlaubte Abfragen werden weitergeleitet, ohne die
Hauptschleife zu blockieren, und DNS läuft in einem eigenen FreeRTOS-Task, sodass ein
langsamer Web-Client es nie ausbremsen kann (gemeinsamer Zustand ist durch einen Mutex
geschützt). Bis zu 16 Anfragen (`MAX_PENDING`) warten gleichzeitig auf ihre Upstream-Antwort
und werden über eine zufällige Transaktions-ID, die Question-Section und die
Quelladresse zugeordnet, sodass eine verspätete Antwort nie den falschen Client erreichen
kann. Antworten werden gecacht (32 Einträge, `RESP_CACHE_ENTRIES`, höchstens 5 Minuten;
NOERROR-Antworten sowie NODATA/NXDOMAIN mit SOA, unter Verwendung der negativen TTL nach
RFC 2308) und mit um das Cache-Alter reduzierten TTLs ausgeliefert. Blocklisten-Uploads
und Remote-Updates beantworten DNS weiter, während sie laufen; nur der HTTPS-
Connect/Handshake eines Remote-Abrufs blockiert noch für einige Sekunden. Einen
TCP/53-Fallback gibt es nicht.

**Limits pro Client:** Jeder Client bekommt einen Token Bucket (`RATE_QPS`=100 Anfragen/s
dauerhaft, `RATE_BURST`=300) und darf höchstens die Hälfte der Pending-Tabelle belegen
(`MAX_PENDING / 2`). Überzählige Anfragen werden verworfen; das Dashboard zählt sie als
*Rate-limited*. Ein Router oder anderer DNS-Forwarder, der Dein gesamtes LAN über dieses
Gerät leitet, zählt als ein Client; erhöhe in dem Fall die Limits (`build_flags`).

**Sekundärer Resolver (Failover):** Optional kannst Du im Dashboard einen zweiten Upstream
setzen. Eine Anfrage, die innerhalb von 0,8 s keine Antwort erhält, wird zusätzlich dorthin
gesendet (als einfache Anfrage ohne EDNS). Nach 3 solchen Failovers in Folge geht das Gerät
davon aus, dass der primäre Upstream ausgefallen ist, und sendet jede neue Anfrage an
beide, bis der primäre wieder antwortet.

**Wer fragen darf:** Nur Clients mit privater Quelladresse (10/8, 172.16/12, 192.168/16,
169.254/16, 127/8 und 100.64/10 für CGNAT/Tailscale) werden beantwortet; alles andere wird
stillschweigend verworfen. Das verhindert, dass das Gerät zum offenen Resolver wird, falls
Port 53 je aus dem WAN weitergeleitet wird. Clients hinter einem gerouteten VLAN mit
öffentlichen Adressen würden ebenfalls verworfen.

**IPv6:** Dieser Resolver antwortet über IPv4. Wenn Dein Router zusätzlich einen
IPv6-DNS-Server ankündigt (RDNSS/DHCPv6), nutzen Geräte diesen möglicherweise und umgehen
den Blocker; schalte das am Router aus oder verweise es woandershin.

Test:

```bash
dig @<device-ip> doubleclick.net   # -> 0.0.0.0  (blockiert)
dig @<device-ip> github.com        # -> echte IP (weitergeleitet)
```

## Entwicklung

- **Dashboard-Quellen:** `src/web/index.html`, `style.css` und `app.js`. Sie werden per
  `board_build.embed_txtfiles` in die Firmware eingebettet; `main.cpp` setzt beim Ausliefern
  die Platzhalter `%BRAND%`, `%STYLE%` und `%SCRIPT%` ein, der Browser bekommt ein einziges
  Dokument. Das Skript prüfst Du mit `node --check src/web/app.js`.
- **Sprachen:** Die Dashboard-Texte stehen im Wörterbuch `I18N` am Anfang von
  `src/web/app.js` (`en` und `de`); statische Texte in `index.html` tragen die Attribute
  `data-i18n` / `data-i18n-html` / `data-i18n-ph`, dynamische laufen über `tr('key')`. Fehlt ein
  Schlüssel, gilt Englisch. Statustexte, die die Firmware liefert (Blocklisten-Update,
  DNS-Quelle), werden in `STATUS` / `DNS_SRC` zugeordnet; unbekannte erscheinen unverändert. Die Texte des Setup-Portals stehen in `PORTAL_I18N` in
  `src/main.cpp`. Eine weitere Sprache braucht einen neuen Block in `I18N` (und eine Möglichkeit,
  sie zu wählen, denn der Kopf-Button schaltet nur zwischen zwei Sprachen um).
- **Tests:** `python3 tools/test_build_blocklist.py` (Builder) und
  `python3 tools/test_blocklist_format.py` (Lookup und Validierung der Firmware, kompiliert
  `src/blocklist_format.h` mit dem Host-`c++`; wird ohne Compiler übersprungen).
- **CI:** `.github/workflows/build.yml` führt die Tests aus, baut die Firmware und bricht ab,
  wenn das Image über 95 % des OTA-Slots liegt (aktuell ca. 87,5 %), damit die Firmware nicht
  unbemerkt über ihre Partition hinauswächst.
- **Compiler:** Die Firmware wird ohne C++-Exceptions gebaut (`-fno-exceptions` und
  verwandte Flags in `platformio.ini`); das spart ca. 56 KB Flash, weil der Code kein
  `try`/`catch`/`throw` verwendet. LTO (`-flto`) lässt sich mit diesem Arduino-Core nicht
  linken.
- **Benchmark:** `python3 tools/dns_bench.py <device-ip> --count 2000 --workers 4` misst
  Durchsatz und Latenz für blockierte Anfragen (`--cached` und `--allowed` für die anderen
  Pfade). Das Rate-Limit pro Client (`RATE_QPS`, `RATE_BURST`) verwirft Anfragen darüber;
  setze die Werte für eine Messung per `build_flags` hoch. Das Skript erzeugt echte Last, nutze
  es nur gegen Dein eigenes Gerät.

## Stolperfallen (schmerzhaft gelernt)

- **PlatformIO braucht Python 3.10–3.14.** Mit einem neueren System-Python (z. B. 3.15 von
  Homebrew) bricht `pio run` mit „Python version must be ...“ ab; nutze das venv der
  PlatformIO-Extension (`~/.platformio/penv/bin/pio`) oder ein unterstütztes Python.
- DNS-Clients hängen einen **EDNS-OPT**-Record an; eine blockierte Antwort darf nur
  Question + Answer enthalten (ANCOUNT=1, NSCOUNT=ARCOUNT=0), sonst ist sie fehlerhaft.