package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Software catalog: apps users install themselves from the desktop app.

// SoftwareSettings are the store wide switches (settings key "software").
type SoftwareSettings struct {
	RestrictFlathub    bool `json:"restrict_flathub"`     // remotes marked catalog only offer only catalog apps
	StoresReadOnly     bool `json:"stores_read_only"`     // GNOME Software and KDE Discover cannot install
	OnlyManagedRemotes bool `json:"only_managed_remotes"` // every other Flatpak remote is disabled
}

func fp(id string) api.AppSource { return api.AppSource{Kind: "flatpak", Flatpak: id} }
func pkg(debian, fedora string) api.AppSource {
	return api.AppSource{Kind: "package", Debian: debian, Fedora: fedora}
}

// defaultCatalog are the apps a new installation starts with: Flatpak
// first (sandboxed, same version everywhere), distribution packages where
// they exist. Detect lists further package names that already count.
var defaultCatalog = []api.CatalogApp{
	{ID: "firefox", Name: "Firefox", Category: "Internet", Summary: "Web browser by Mozilla", Sources: []api.AppSource{fp("org.mozilla.firefox"), pkg("firefox-esr", "firefox")}, Detect: []string{"firefox", "firefox-esr"}},
	{ID: "thunderbird", Name: "Thunderbird", Category: "Office", Summary: "Email, calendar and contacts", Sources: []api.AppSource{fp("org.mozilla.Thunderbird"), pkg("thunderbird", "thunderbird")}},
	{ID: "chromium", Name: "Chromium", Category: "Internet", Summary: "Open source web browser", Sources: []api.AppSource{fp("org.chromium.Chromium"), pkg("chromium", "chromium")}, Detect: []string{"chromium-browser"}},
	{ID: "google-chrome", Name: "Google Chrome", Category: "Internet", Summary: "Web browser by Google", Sources: []api.AppSource{fp("com.google.Chrome")}, Detect: []string{"google-chrome-stable"}},
	{ID: "libreoffice", Name: "LibreOffice", Category: "Office", Summary: "Documents, spreadsheets and presentations", Sources: []api.AppSource{fp("org.libreoffice.LibreOffice"), pkg("libreoffice", "libreoffice")}, Detect: []string{"libreoffice-core", "libreoffice-writer"}},
	{ID: "gimp", Name: "GIMP", Category: "Graphics", Summary: "Image editor", Sources: []api.AppSource{fp("org.gimp.GIMP"), pkg("gimp", "gimp")}},
	{ID: "inkscape", Name: "Inkscape", Category: "Graphics", Summary: "Vector graphics editor", Sources: []api.AppSource{fp("org.inkscape.Inkscape"), pkg("inkscape", "inkscape")}},
	{ID: "vlc", Name: "VLC", Category: "Multimedia", Summary: "Media player", Sources: []api.AppSource{fp("org.videolan.VLC"), pkg("vlc", "vlc")}},
	{ID: "vscode", Name: "Visual Studio Code", Category: "Development", Summary: "Code editor by Microsoft", Sources: []api.AppSource{fp("com.visualstudio.code")}, Detect: []string{"code"}},
	{ID: "slack", Name: "Slack", Category: "Communication", Summary: "Team chat", Sources: []api.AppSource{fp("com.slack.Slack")}, Detect: []string{"slack-desktop", "slack"}},
	{ID: "zoom", Name: "Zoom", Category: "Communication", Summary: "Video meetings", Sources: []api.AppSource{fp("us.zoom.Zoom")}, Detect: []string{"zoom"}},
	{ID: "spotify", Name: "Spotify", Category: "Multimedia", Summary: "Music streaming", Sources: []api.AppSource{fp("com.spotify.Client")}, Detect: []string{"spotify-client"}},
	{ID: "discord", Name: "Discord", Category: "Communication", Summary: "Voice and text chat", Sources: []api.AppSource{fp("com.discordapp.Discord")}, Detect: []string{"discord"}},
	{ID: "signal", Name: "Signal", Category: "Communication", Summary: "Private messenger", Sources: []api.AppSource{fp("org.signal.Signal")}, Detect: []string{"signal-desktop"}},
	{ID: "telegram", Name: "Telegram", Category: "Communication", Summary: "Messenger", Sources: []api.AppSource{fp("org.telegram.desktop"), pkg("telegram-desktop", "")}},
	{ID: "keepassxc", Name: "KeePassXC", Category: "Security", Summary: "Password manager", Sources: []api.AppSource{fp("org.keepassxc.KeePassXC"), pkg("keepassxc", "keepassxc")}},
	{ID: "bitwarden", Name: "Bitwarden", Category: "Security", Summary: "Password manager", Sources: []api.AppSource{fp("com.bitwarden.desktop")}, Detect: []string{"bitwarden"}},
	{ID: "obs-studio", Name: "OBS Studio", Category: "Multimedia", Summary: "Screen recording and streaming", Sources: []api.AppSource{fp("com.obsproject.Studio"), pkg("obs-studio", "obs-studio")}},
	{ID: "audacity", Name: "Audacity", Category: "Multimedia", Summary: "Audio editor", Sources: []api.AppSource{fp("org.audacityteam.Audacity"), pkg("audacity", "audacity")}},
	{ID: "blender", Name: "Blender", Category: "Graphics", Summary: "3D creation suite", Sources: []api.AppSource{fp("org.blender.Blender"), pkg("blender", "blender")}},
	{ID: "remmina", Name: "Remmina", Category: "Utilities", Summary: "Remote desktop client", Sources: []api.AppSource{fp("org.remmina.Remmina"), pkg("remmina", "remmina")}},
	{ID: "filezilla", Name: "FileZilla", Category: "Utilities", Summary: "FTP and SFTP client", Sources: []api.AppSource{fp("org.filezillaproject.Filezilla"), pkg("filezilla", "filezilla")}},
	{ID: "nextcloud", Name: "Nextcloud", Category: "Office", Summary: "File sync client", Sources: []api.AppSource{fp("com.nextcloud.desktopclient.nextcloud"), pkg("nextcloud-desktop", "nextcloud-client")}},
	{ID: "element", Name: "Element", Category: "Communication", Summary: "Matrix messenger", Sources: []api.AppSource{fp("im.riot.Riot")}, Detect: []string{"element-desktop"}},
	{ID: "postman", Name: "Postman", Category: "Development", Summary: "API client", Sources: []api.AppSource{fp("com.getpostman.Postman")}},
}

//go:embed vendorkeys
var vendorKeys embed.FS

// vendorIcons are icons of seeded apps that are not on Flathub, named by slug.
//
//go:embed vendoricons
var vendorIcons embed.FS

// seedVendorIcons sets them where the app has no icon yet (migration 8).
func seedVendorIcons(ctx context.Context, tx pgx.Tx) error {
	files, err := vendorIcons.ReadDir("vendoricons")
	if err != nil {
		return err
	}
	for _, f := range files {
		png, err := vendorIcons.ReadFile("vendoricons/" + f.Name())
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE catalog_apps SET icon=$2 WHERE slug=$1 AND icon IS NULL`, strings.TrimSuffix(f.Name(), ".png"), png); err != nil {
			return err
		}
	}
	return nil
}

func vendorKey(name string) string {
	b, err := vendorKeys.ReadFile("vendorkeys/" + name + ".asc")
	if err != nil {
		panic(err)
	}
	return string(b)
}

// vendorPkg is a package source from the vendor's own repositories.
func vendorPkg(debian, fedora string, repos ...api.Repository) api.AppSource {
	src := pkg(debian, fedora)
	src.Repos = repos
	return src
}

// moreCatalog came with migration 7: 50 further apps and VPN clients from
// their vendors' repositories (they need a system service, so no Flatpak).
var moreCatalog = append([]api.CatalogApp{
	{ID: "mullvad-vpn", Name: "Mullvad VPN", Category: "Security", Summary: "VPN client by Mullvad", Sources: []api.AppSource{vendorPkg("mullvad-vpn", "mullvad-vpn",
		api.Repository{Name: "mullvad", Family: "debian", URL: "https://repository.mullvad.net/deb/stable", Suites: "stable", Components: "main", Key: vendorKey("mullvad")},
		api.Repository{Name: "mullvad", Family: "fedora", URL: "https://repository.mullvad.net/rpm/stable/$basearch", Key: vendorKey("mullvad")})}},
	// ponytail: one Debian suite for every Debian family distribution; Tailscale's
	// packages are static and identical across suites. Per codename suites if that changes.
	{ID: "tailscale", Name: "Tailscale", Category: "Security", Summary: "Mesh VPN based on WireGuard", Sources: []api.AppSource{vendorPkg("tailscale", "tailscale",
		api.Repository{Name: "tailscale", Family: "debian", URL: "https://pkgs.tailscale.com/stable/debian", Suites: "bookworm", Components: "main", Key: vendorKey("tailscale")},
		api.Repository{Name: "tailscale", Family: "fedora", URL: "https://pkgs.tailscale.com/stable/fedora/$basearch", Key: vendorKey("tailscale")})}},
	{ID: "netbird", Name: "NetBird", Category: "Security", Summary: "Mesh VPN based on WireGuard, with tray app", Sources: []api.AppSource{vendorPkg("netbird netbird-ui", "netbird netbird-ui",
		api.Repository{Name: "netbird", Family: "debian", URL: "https://pkgs.netbird.io/debian", Suites: "stable", Components: "main", Key: vendorKey("netbird-debian")},
		api.Repository{Name: "netbird", Family: "fedora", URL: "https://pkgs.netbird.io/yum/", Key: vendorKey("netbird-fedora"), SignedMetadata: true})}, Detect: []string{"netbird"}},
}, []api.CatalogApp{
	{ID: "anydesk", Name: "AnyDesk", Category: "Utilities", Summary: "Remote desktop", Sources: []api.AppSource{fp("com.anydesk.Anydesk")}},
	{ID: "brave", Name: "Brave", Category: "Internet", Summary: "Web browser with ad blocking", Sources: []api.AppSource{fp("com.brave.Browser")}},
	{ID: "calibre", Name: "calibre", Category: "Office", Summary: "E-book library and reader", Sources: []api.AppSource{fp("com.calibre_ebook.calibre"), pkg("calibre", "calibre")}},
	{ID: "cryptomator", Name: "Cryptomator", Category: "Security", Summary: "Encryption for cloud storage", Sources: []api.AppSource{fp("org.cryptomator.Cryptomator")}},
	{ID: "darktable", Name: "darktable", Category: "Graphics", Summary: "Photo workflow and raw developer", Sources: []api.AppSource{fp("org.darktable.Darktable"), pkg("darktable", "darktable")}},
	{ID: "dbeaver", Name: "DBeaver Community", Category: "Development", Summary: "Database tool", Sources: []api.AppSource{fp("io.dbeaver.DBeaverCommunity")}},
	{ID: "deja-dup", Name: "Déjà Dup", Category: "Utilities", Summary: "Backups", Sources: []api.AppSource{fp("org.gnome.DejaDup"), pkg("deja-dup", "deja-dup")}},
	{ID: "drawio", Name: "draw.io", Category: "Office", Summary: "Diagrams", Sources: []api.AppSource{fp("com.jgraph.drawio.desktop")}},
	{ID: "evince", Name: "Document Viewer", Category: "Office", Summary: "PDF and document viewer", Sources: []api.AppSource{fp("org.gnome.Evince"), pkg("evince", "evince")}},
	{ID: "flameshot", Name: "Flameshot", Category: "Utilities", Summary: "Screenshots with annotations", Sources: []api.AppSource{fp("org.flameshot.Flameshot"), pkg("flameshot", "flameshot")}},
	{ID: "freecad", Name: "FreeCAD", Category: "Graphics", Summary: "Parametric 3D CAD", Sources: []api.AppSource{fp("org.freecad.FreeCAD"), pkg("freecad", "freecad")}},
	{ID: "github-desktop", Name: "GitHub Desktop", Category: "Development", Summary: "Git client for GitHub", Sources: []api.AppSource{fp("io.github.shiftey.Desktop")}},
	{ID: "gnome-boxes", Name: "Boxes", Category: "Utilities", Summary: "Virtual machines", Sources: []api.AppSource{fp("org.gnome.Boxes"), pkg("gnome-boxes", "gnome-boxes")}},
	{ID: "handbrake", Name: "HandBrake", Category: "Multimedia", Summary: "Video transcoder", Sources: []api.AppSource{fp("fr.handbrake.ghb"), pkg("handbrake", "")}},
	{ID: "intellij-idea", Name: "IntelliJ IDEA", Category: "Development", Summary: "Java and Kotlin IDE", Sources: []api.AppSource{fp("com.jetbrains.IntelliJ-IDEA-Community")}},
	{ID: "jitsi-meet", Name: "Jitsi Meet", Category: "Communication", Summary: "Video meetings", Sources: []api.AppSource{fp("org.jitsi.jitsi-meet")}},
	{ID: "joplin", Name: "Joplin", Category: "Office", Summary: "Notes and to-dos", Sources: []api.AppSource{fp("net.cozic.joplin_desktop")}},
	{ID: "kate", Name: "Kate", Category: "Development", Summary: "Text editor", Sources: []api.AppSource{fp("org.kde.kate"), pkg("kate", "kate")}},
	{ID: "kdenlive", Name: "Kdenlive", Category: "Multimedia", Summary: "Video editor", Sources: []api.AppSource{fp("org.kde.kdenlive"), pkg("kdenlive", "kdenlive")}},
	{ID: "kicad", Name: "KiCad", Category: "Development", Summary: "Schematic and circuit board design", Sources: []api.AppSource{fp("org.kicad.KiCad"), pkg("kicad", "kicad")}},
	{ID: "krita", Name: "Krita", Category: "Graphics", Summary: "Digital painting", Sources: []api.AppSource{fp("org.kde.krita"), pkg("krita", "krita")}},
	{ID: "localsend", Name: "LocalSend", Category: "Utilities", Summary: "Share files with nearby devices", Sources: []api.AppSource{fp("org.localsend.localsend_app")}},
	{ID: "mattermost", Name: "Mattermost", Category: "Communication", Summary: "Team chat", Sources: []api.AppSource{fp("com.mattermost.Desktop")}},
	{ID: "meld", Name: "Meld", Category: "Development", Summary: "Compare and merge files", Sources: []api.AppSource{fp("org.gnome.meld"), pkg("meld", "meld")}},
	{ID: "microsoft-edge", Name: "Microsoft Edge", Category: "Internet", Summary: "Web browser by Microsoft", Sources: []api.AppSource{fp("com.microsoft.Edge")}},
	{ID: "mpv", Name: "mpv", Category: "Multimedia", Summary: "Media player", Sources: []api.AppSource{fp("io.mpv.Mpv"), pkg("mpv", "mpv")}},
	{ID: "mullvad-browser", Name: "Mullvad Browser", Category: "Internet", Summary: "Privacy focused web browser", Sources: []api.AppSource{fp("net.mullvad.MullvadBrowser")}},
	{ID: "obsidian", Name: "Obsidian", Category: "Office", Summary: "Markdown knowledge base", Sources: []api.AppSource{fp("md.obsidian.Obsidian")}},
	{ID: "okular", Name: "Okular", Category: "Office", Summary: "Document viewer with annotations", Sources: []api.AppSource{fp("org.kde.okular"), pkg("okular", "okular")}},
	{ID: "onlyoffice", Name: "ONLYOFFICE", Category: "Office", Summary: "Documents, spreadsheets and presentations", Sources: []api.AppSource{fp("org.onlyoffice.desktopeditors")}},
	{ID: "pdfarranger", Name: "PDF Arranger", Category: "Office", Summary: "Merge, sort and crop PDFs", Sources: []api.AppSource{fp("com.github.jeromerobert.pdfarranger"), pkg("pdfarranger", "pdfarranger")}},
	{ID: "podman-desktop", Name: "Podman Desktop", Category: "Development", Summary: "Containers and Kubernetes", Sources: []api.AppSource{fp("io.podman_desktop.PodmanDesktop")}},
	{ID: "proton-pass", Name: "Proton Pass", Category: "Security", Summary: "Password manager", Sources: []api.AppSource{fp("me.proton.Pass")}},
	{ID: "proton-vpn", Name: "Proton VPN", Category: "Security", Summary: "VPN client", Sources: []api.AppSource{fp("com.protonvpn.www")}},
	{ID: "pycharm", Name: "PyCharm", Category: "Development", Summary: "Python IDE", Sources: []api.AppSource{fp("com.jetbrains.PyCharm-Community")}},
	{ID: "rocketchat", Name: "Rocket.Chat", Category: "Communication", Summary: "Team chat", Sources: []api.AppSource{fp("chat.rocket.RocketChat")}},
	{ID: "rustdesk", Name: "RustDesk", Category: "Utilities", Summary: "Remote desktop", Sources: []api.AppSource{fp("com.rustdesk.RustDesk")}},
	{ID: "teams-for-linux", Name: "Teams for Linux", Category: "Communication", Summary: "Unofficial Microsoft Teams client", Sources: []api.AppSource{fp("com.github.IsmaelMartinez.teams_for_linux")}},
	{ID: "tor-browser", Name: "Tor Browser", Category: "Internet", Summary: "Anonymous web browser", Sources: []api.AppSource{fp("org.torproject.torbrowser-launcher"), pkg("torbrowser-launcher", "torbrowser-launcher")}},
	{ID: "trayscale", Name: "Trayscale", Category: "Utilities", Summary: "Tray app for Tailscale", Sources: []api.AppSource{fp("dev.deedles.Trayscale")}},
	{ID: "virt-manager", Name: "Virtual Machine Manager", Category: "Utilities", Summary: "Manage KVM virtual machines", Sources: []api.AppSource{fp("org.virt_manager.virt-manager"), pkg("virt-manager", "virt-manager")}},
	{ID: "vivaldi", Name: "Vivaldi", Category: "Internet", Summary: "Web browser", Sources: []api.AppSource{fp("com.vivaldi.Vivaldi")}},
	{ID: "vscodium", Name: "VSCodium", Category: "Development", Summary: "Code editor without telemetry", Sources: []api.AppSource{fp("com.vscodium.codium")}, Detect: []string{"codium"}},
	{ID: "wireshark", Name: "Wireshark", Category: "Development", Summary: "Network protocol analyzer", Sources: []api.AppSource{fp("org.wireshark.Wireshark"), pkg("wireshark", "wireshark")}},
	{ID: "xournalpp", Name: "Xournal++", Category: "Office", Summary: "Handwritten notes and PDF annotation", Sources: []api.AppSource{fp("com.github.xournalpp.xournalpp"), pkg("xournalpp", "xournalpp")}},
	{ID: "zotero", Name: "Zotero", Category: "Education", Summary: "Research and citations", Sources: []api.AppSource{fp("org.zotero.Zotero")}},
	{ID: "zulip", Name: "Zulip", Category: "Communication", Summary: "Team chat", Sources: []api.AppSource{fp("org.zulip.Zulip")}},
	{ID: "bruno", Name: "Bruno", Category: "Development", Summary: "API client", Sources: []api.AppSource{fp("com.usebruno.Bruno")}},
	{ID: "shotcut", Name: "Shotcut", Category: "Multimedia", Summary: "Video editor", Sources: []api.AppSource{fp("org.shotcut.Shotcut")}},
	{ID: "scribus", Name: "Scribus", Category: "Graphics", Summary: "Desktop publishing", Sources: []api.AppSource{fp("net.scribus.Scribus"), pkg("scribus", "scribus")}},
}...)

// seedCatalog adds the default apps once (migration 5); apps an admin
// deletes stay deleted.
func seedCatalog(ctx context.Context, tx pgx.Tx) error { return seedApps(ctx, tx, defaultCatalog) }

func seedApps(ctx context.Context, tx pgx.Tx, apps []api.CatalogApp) error {
	for _, a := range apps {
		src, _ := json.Marshal(a.Sources)
		if _, err := tx.Exec(ctx, `INSERT INTO catalog_apps(slug, name, summary, category, mode, sources, detect)
			VALUES ($1,$2,$3,$4,'available',$5,$6) ON CONFLICT (slug) DO NOTHING`,
			a.ID, a.Name, a.Summary, a.Category, src, append([]string{}, a.Detect...)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) softwareSettings(ctx context.Context, q querier) (SoftwareSettings, error) {
	var v SoftwareSettings
	var raw []byte
	err := q.QueryRow(ctx, `SELECT value FROM settings WHERE key='software'`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal(raw, &v)
}

type catalogRow struct {
	api.CatalogApp
	Enabled  bool
	Tenant   int64 `json:"tenant_id"`
	Shared   bool  `json:"shared"`
	HasIcon  bool
	Updated  time.Time
	Installs int
	// the app's own mode and signature from before catalogs (migration 15);
	// only read to tell an app changed by an older server
	LegacyMode string `json:"-"`
	LegacySig  string `json:"-"`
	AppSig     string `json:"-"` // the app without a mode (signCatalogApp)
	secretBy   string // who set new secret values (writeSecrets)
}

const catalogCols = `slug, name, summary, category, sources, detect, enabled, tenant_id, shared, icon_hash <> '', icon_hash, updated_at, seq, mode, signature, app_signature`

func scanCatalog(row pgx.CollectableRow) (catalogRow, error) {
	var r catalogRow
	var src []byte
	err := row.Scan(&r.ID, &r.Name, &r.Summary, &r.Category, &src, &r.Detect, &r.Enabled, &r.Tenant, &r.Shared, &r.HasIcon, &r.IconHash, &r.Updated, &r.Seq,
		&r.LegacyMode, &r.LegacySig, &r.AppSig)
	if err == nil {
		err = json.Unmarshal(src, &r.Sources)
	}
	return r, err
}

func (s *Server) catalogApps(ctx context.Context, q querier, where string, args ...any) ([]catalogRow, error) {
	rows, err := q.Query(ctx, `SELECT `+catalogCols+` FROM catalog_apps `+where+` ORDER BY lower(name), slug`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCatalog)
}

// deviceCatalog is the catalog a device gets: the entries of the catalogs
// that reach it (resolveCatalogs), per app the strongest, with the device's
// requests, and per device user the entries that reach only the user.
// A store policy declaration of the device overrides the console default.
func (s *Server) deviceCatalog(ctx context.Context, tx pgx.Tx, deviceID string, chain []blueprintRec, policy *api.SoftwareStore) (*api.Catalog, error) {
	set, err := s.softwareSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	if policy != nil {
		set = SoftwareSettings{RestrictFlathub: policy.RestrictFlathub, StoresReadOnly: policy.StoresReadOnly, OnlyManagedRemotes: policy.OnlyManagedRemotes}
	}
	remotes, err := s.catalogRemotes(ctx, tx)
	if err != nil {
		return nil, err
	}
	// changed outside the console: never delivered, and loud in the log
	remotes = slices.DeleteFunc(remotes, func(r api.CatalogRemote) bool {
		if dataSigOK(api.CatalogRemoteSigned(r), r.Signature) {
			return false
		}
		slog.Error("catalog remote signature invalid, remote not delivered", "remote", r.Name)
		return true
	})
	res, err := s.resolveCatalogs(ctx, tx, deviceID, chain, true)
	if err != nil {
		return nil, err
	}
	slugs := make([]string, 0, len(res.Device))
	for app := range res.Device {
		slugs = append(slugs, app)
	}
	for _, m := range res.Users {
		for app := range m {
			slugs = append(slugs, app)
		}
	}
	apps, err := s.catalogApps(ctx, tx, `WHERE slug = ANY($1)`, slugs)
	if err != nil {
		return nil, err
	}
	// app -> Status and Install, also from approved Flatpak requests that
	// created or linked the app (no age limit, unlike the Requests list
	// below). Install holds only until the agent reported
	// the app installed: the install runs once, a removal by the user is final.
	// A user's own request counts for the apps of the user's section.
	// A request a user made from their own section (the app reaches the
	// user stronger than the device) is that user's: its approval must never
	// set the device section's state, or "approve and install" of a per
	// user app installs it system wide as root.
	perUser := func(app, user string) bool {
		_, ok := res.Users[user][app]
		return ok
	}
	reqs := map[string]api.RequestState{}     // device section: latest of the device's own requests
	userReqs := map[string]api.RequestState{} // user section: latest of the user, key app + "\x00" + user
	rows, err := tx.Query(ctx, `SELECT app, username, status, install AND status='approved' AND install_state <> 'installed', id FROM catalog_requests
		WHERE device_id=$1 AND app IS NOT NULL AND (flatpak='' OR status='approved') ORDER BY id`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var app, user string
		var st api.RequestState
		var id int64
		if err := rows.Scan(&app, &user, &st.Status, &st.Install, &id); err != nil {
			rows.Close()
			return nil, err
		}
		if !perUser(app, user) {
			reqs[app] = st // ordered by id: the latest wins
		}
		if user != "" {
			userReqs[app+"\x00"+user] = st
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	c := &api.Catalog{Apps: []api.CatalogApp{}, RestrictFlathub: set.RestrictFlathub, StoresReadOnly: set.StoresReadOnly,
		Remotes: remotes, OnlyManagedRemotes: set.OnlyManagedRemotes}
	rows, err = tx.Query(ctx, `SELECT DISTINCT ON (flatpak) flatpak, app_name, status, coalesce(app, ''), install AND status='approved' AND install_state <> 'installed', username
		FROM catalog_requests WHERE device_id=$1 AND flatpak <> '' AND created_at > now() - interval '90 days' ORDER BY flatpak, created_at DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	if c.Requests, err = pgx.CollectRows(rows, pgx.RowToStructByPos[api.RequestState]); err != nil {
		return nil, err
	}
	for _, r := range c.Requests { // an approved request makes the new app this device's approved app
		if r.Status == "approved" && r.App != "" {
			if !perUser(r.App, r.User) {
				reqs[r.App] = api.RequestState{Status: r.Status, Install: r.Install}
			}
			if r.User != "" {
				userReqs[r.App+"\x00"+r.User] = api.RequestState{Status: r.Status, Install: r.Install}
			}
		}
	}
	for _, a := range apps {
		h, ok := res.Device[a.ID]
		if !ok {
			continue
		}
		if app, ok := entryApp(a, h); ok {
			app.Request, app.Install = reqs[a.ID].Status, reqs[a.ID].Install
			c.Apps = append(c.Apps, app)
		}
	}
	users := make([]string, 0, len(res.Users))
	for u := range res.Users {
		users = append(users, u)
	}
	slices.Sort(users)
	for _, u := range users {
		uc := api.UserCatalog{Username: u, Apps: []api.CatalogApp{}}
		for _, a := range apps {
			h, ok := res.Users[u][a.ID]
			if !ok {
				continue
			}
			if app, ok := entryApp(a, h); ok {
				st := userReqs[a.ID+"\x00"+u]
				app.Request, app.Install = st.Status, st.Install
				uc.Apps = append(uc.Apps, app)
			}
		}
		for _, r := range c.Requests {
			if r.User == u {
				uc.Requests = append(uc.Requests, r)
			}
		}
		if len(uc.Apps) > 0 {
			c.Users = append(c.Users, uc)
		}
	}
	c.Hash = catalogHash(c)
	return c, nil
}

// userSection is the section of a local user in c, or nil.
func userSection(c *api.Catalog, user string) *api.UserCatalog {
	if user == "" {
		return nil
	}
	for i := range c.Users {
		if c.Users[i].Username == user {
			return &c.Users[i]
		}
	}
	return nil
}

func findApp(apps []api.CatalogApp, id string) (api.CatalogApp, bool) {
	i := slices.IndexFunc(apps, func(a api.CatalogApp) bool { return a.ID == id })
	if i < 0 {
		return api.CatalogApp{}, false
	}
	return apps[i], true
}

// recordAppRequests stores users' requests for "request" apps from a check
// in and returns those it recorded; an open or approved request is not
// duplicated.
func recordAppRequests(ctx context.Context, tx pgx.Tx, deviceID string, reqs []api.AppRequest, catalog *api.Catalog) ([]api.AppRequest, error) {
	var recorded []api.AppRequest
	for _, r := range reqs[:min(len(reqs), 50)] { // each is audited
		if len(r.User) > 64 || len(r.Note) > 500 || len(r.Name) > 80 {
			continue
		}
		// device supplied text the console, the CLI and notifications show:
		// no control characters (terminal escapes), names on one line
		r.Name, r.User, r.Note = oneLine(cleanText(r.Name)), oneLine(cleanText(r.User)), cleanText(r.Note)
		if r.App == "" && r.Flatpak != "" {
			ok, err := recordNewAppRequest(ctx, tx, deviceID, r, catalog)
			if err != nil {
				return nil, err
			}
			if ok {
				recorded = append(recorded, r)
			}
			continue
		}
		// on request in the requesting user's section (it holds only apps
		// stronger there than on the device; sections exist only for active
		// device users), else in the device's section: the order the agent
		// offers it in
		app, inDevice := findApp(catalog.Apps, r.App)
		if sec := userSection(catalog, r.User); sec != nil {
			if a, ok := findApp(sec.Apps, r.App); ok {
				app, inDevice = a, false
			}
		}
		if app.Mode != api.AppOnRequest {
			continue
		}
		// one open request per device, or per user for a user's own app
		var open bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_requests WHERE device_id=$1 AND app=$2 AND status IN ('pending','approved')
				AND ($4 OR username=$3))`, deviceID, r.App, truncate(r.User, 64), inDevice).Scan(&open); err != nil {
			return nil, err
		}
		if open {
			continue
		}
		var cat *int64 // the catalog whose entry won
		if app.CatalogID != 0 {
			cat = &app.CatalogID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO catalog_requests(device_id, app, username, note, catalog_id) VALUES ($1,$2,$3,$4,$5)`,
			deviceID, truncate(r.App, 120), truncate(r.User, 64), truncate(r.Note, 500), cat); err != nil {
			return nil, err
		}
		if err := audit(ctx, tx, "device:"+deviceID, "catalog.request", deviceID, truncate(r.App, 120)+" for "+truncate(r.User, 64)+": "+truncate(r.Note, 200)); err != nil {
			return nil, err
		}
		recorded = append(recorded, r)
	}
	return recorded, nil
}

// recordInstallStates stores the agent's result of an "approve and install"
// request from the catalog states of a check in: installed, or
// install_failed with the error. An installed request stays installed. A
// per user state (User set) lands only on that user's latest request. It
// redacts the errors in apps itself: call it before storing the inventory.
func recordInstallStates(ctx context.Context, tx pgx.Tx, deviceID string, apps []api.AppState) error {
	if len(apps) == 0 {
		return nil
	}
	// errors may quote a hook's output: stored without the app's param
	// values (C9), redacted in place so the stored inventory has them too
	vals := map[string][]string{}
	for i, a := range apps {
		if a.Error == "" {
			continue
		}
		v, seen := vals[a.ID]
		if !seen {
			var err error
			if v, err = appParamValues(ctx, tx, deviceID, a.ID); err != nil {
				return err
			}
			vals[a.ID] = v
		}
		apps[i].Error = redactValues(a.Error, v)
	}
	if err := recordHookFailures(ctx, tx, deviceID, apps); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE catalog_requests q
		SET install_state = CASE WHEN (s->>'installed')::boolean THEN 'installed' ELSE 'install_failed' END,
		    install_error = CASE WHEN (s->>'installed')::boolean THEN '' ELSE left(s->>'error', 500) END
		FROM jsonb_array_elements($2::jsonb) s
		WHERE q.device_id=$1 AND q.app = s->>'id' AND q.status='approved' AND q.install AND q.install_state <> 'installed'
		  AND ((s->>'installed')::boolean OR coalesce(s->>'error', '') <> '')
		  AND (coalesce(s->>'user', '') = '' OR q.username = s->>'user')
		  AND q.id = (SELECT max(id) FROM catalog_requests WHERE device_id=$1 AND app=q.app
			AND (coalesce(s->>'user', '') = '' OR username = s->>'user'))`, deviceID, jsonb(apps))
	return err
}

// recordHookFailures keeps the failed hook phase per app as the agent
// reports it (api.AppState Phase and Failures); an installed app clears its
// rows. Only device level states (User empty): hooks never run per user.
func recordHookFailures(ctx context.Context, tx pgx.Tx, deviceID string, apps []api.AppState) error {
	_, err := tx.Exec(ctx, `WITH s AS (SELECT e AS v FROM jsonb_array_elements($2::jsonb) e WHERE coalesce(e->>'user', '') = ''),
		del AS (DELETE FROM hook_failures h USING s WHERE h.device_id=$1 AND h.app = s.v->>'id' AND coalesce((s.v->>'installed')::boolean, false))
		INSERT INTO hook_failures(device_id, app, phase, count, error)
		SELECT $1, left(v->>'id', 64), v->>'phase', least(greatest(coalesce((v->>'failures')::int, 0), 0), 1000), left(coalesce(v->>'error', ''), 500) FROM s
		WHERE v->>'phase' IN ('check', 'pre', 'install', 'post', 'uninstall') AND NOT coalesce((v->>'installed')::boolean, false)
		ON CONFLICT (device_id, app, phase) DO UPDATE SET count=EXCLUDED.count, error=EXCLUDED.error, updated_at=now()`, deviceID, jsonb(apps))
	return err
}

// ---- icons and Flathub metadata ----

// iconLoop looks up requested Flatpaks whose lookup is pending or failed
// (first: admins wait for them) and fetches icons of Flatpak apps from
// Flathub's appstream data.
func (s *Server) iconLoop(ctx context.Context) {
	for {
		s.lookupRequestMeta(ctx, "", "error") // bounded by metaLookupTimeout
		s.fetchIcons(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

// flathubSource is the Flatpak ID of an app's first source on Flathub, or "".
func flathubSource(a api.CatalogApp) string {
	for _, src := range a.Sources {
		if src.Kind == "flatpak" && remoteOrFlathub(src.Remote) == "flathub" {
			return src.Flatpak
		}
	}
	return ""
}

// storeCatalogMeta writes Flathub's summary, category and icon to an app
// and keeps them as the last fetched values (meta_*). A field changes only
// while it is empty or still the last fetched value: admins' own texts and
// icons stay. The name is signed and the admin's: never changed. It
// reports whether the app changed.
func storeCatalogMeta(ctx context.Context, q querier, slug string, info flathubInfo) (bool, error) {
	var changed bool
	err := q.QueryRow(ctx, `WITH old AS (SELECT summary, category, icon_hash FROM catalog_apps WHERE slug=$1)
		UPDATE catalog_apps a SET
			summary = CASE WHEN $2 <> '' AND (a.summary = '' OR a.summary = a.meta_summary) THEN $2 ELSE a.summary END,
			category = CASE WHEN $3 <> '' AND (a.category = '' OR a.category = a.meta_category) THEN $3 ELSE a.category END,
			icon = CASE WHEN $4::bytea IS NOT NULL AND (a.icon IS NULL OR a.icon_hash = a.meta_icon_hash) THEN $4::bytea ELSE a.icon END,
			meta_summary = CASE WHEN $2 <> '' THEN $2 ELSE a.meta_summary END,
			meta_category = CASE WHEN $3 <> '' THEN $3 ELSE a.meta_category END,
			meta_icon_hash = coalesce(encode(sha256($4::bytea), 'hex'), a.meta_icon_hash),
			meta_at = now(), icon_tried = now()
		FROM old WHERE a.slug = $1
		RETURNING (a.summary, a.category, a.icon_hash) IS DISTINCT FROM (old.summary, old.category, old.icon_hash)`,
		slug, info.App.Summary, info.App.Category, info.Icon).Scan(&changed)
	if errors.Is(err, pgx.ErrNoRows) { // deleted meanwhile
		return false, nil
	}
	return changed, err
}

// fetchIcons completes catalog apps from Flathub's appstream data: icon,
// and summary and category when empty (taken over Flatpaks, older
// entries). Admins' own texts and icons stay. Each app is tried once a day.
// When Flathub fails (unreachable, busy) the run ends: the apps left are
// tried in the next run, and an air gapped server does not spend hours on
// timeouts.
func (s *Server) fetchIcons(ctx context.Context) {
	apps, err := s.catalogApps(ctx, s.db, `WHERE (icon IS NULL OR summary = '' OR category = '')
		AND (icon_tried IS NULL OR icon_tried < now() - interval '1 day')`)
	if err != nil {
		s.log.Warn("catalog icons", "err", err)
		return
	}
	for _, a := range apps {
		if id := flathubSource(a.CatalogApp); id != "" {
			info, err := s.flathubApp(ctx, id)
			switch {
			case err == nil:
				_, _ = storeCatalogMeta(ctx, s.db, a.ID, info)
			case errors.Is(err, errFlathubNoApp):
				// not on Flathub with metadata; the icon may still be in the repository
				ictx, cancel := context.WithTimeout(ctx, 20*time.Second)
				png, err := flathubGet(ictx, "https://dl.flathub.org/repo/appstream/x86_64/icons/128x128/"+id+".png", maxLogo+1)
				cancel()
				if err == nil && len(png) > 0 && validLogo(png) == nil {
					_, _ = s.db.Exec(ctx, `UPDATE catalog_apps SET icon = coalesce(icon, $2) WHERE slug = $1`, a.ID, png)
				}
			default:
				s.log.Warn("catalog icons", "app", a.ID, "err", err)
				return
			}
		}
		_, _ = s.db.Exec(ctx, `UPDATE catalog_apps SET icon_tried=now() WHERE slug=$1`, a.ID)
	}
}

// catalogRefresh is what a refresh of the Flathub metadata did.
type catalogRefresh struct {
	Checked  int `json:"checked"`  // catalog apps from Flathub
	Updated  int `json:"updated"`  // of them changed
	Failed   int `json:"failed"`   // Flathub did not answer or has no such app
	Requests int `json:"requests"` // open requests looked up again
}

var errRefreshRunning = &userError{http.StatusConflict, "A refresh is running already."}

// flathubWorkers bounds the parallel calls to Flathub.
const flathubWorkers = 4

// advisory lock keys of the Flathub jobs, one run across all instances
// (next to those in cluster.go)
const (
	lockCatalogRefresh = 7376 // refreshCatalogMeta
	lockCatalogLookup  = 7377 // lookupRequestMeta
)

// eachFlathub runs fn for every item on flathubWorkers goroutines. A panic
// on unexpected data is logged and costs only its item, never the server.
func eachFlathub[T any](s *Server, items []T, fn func(T)) {
	work := make(chan T)
	var wg sync.WaitGroup
	for range flathubWorkers {
		wg.Go(func() {
			for it := range work {
				func() {
					defer func() {
						if p := recover(); p != nil {
							s.log.Error("flathub worker panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
						}
					}()
					fn(it)
				}()
			}
		})
	}
	for _, it := range items {
		work <- it
	}
	close(work)
	wg.Wait()
}

// refreshCatalogMeta fetches summary, category and icon of every catalog
// app on Flathub again (storeCatalogMeta keeps admins' changes) and looks up
// the open requests for Flatpaks outside the catalog. Flathub errors are
// counted, not fatal. One run at a time across all server instances, audited.
func (s *Server) refreshCatalogMeta(ctx context.Context, actor string) (catalogRefresh, error) {
	var res catalogRefresh
	if !s.metaRefresh.TryLock() {
		return res, errRefreshRunning
	}
	defer s.metaRefresh.Unlock()
	unlock, err := clusterLock(ctx, s.db, lockCatalogRefresh, 0)
	if errors.Is(err, errLockBusy) {
		return res, errRefreshRunning // on another instance
	}
	if err != nil {
		return res, err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute) // below the console's write timeout
	defer cancel()
	apps, err := s.catalogApps(ctx, s.db, "")
	if err != nil {
		return res, err
	}
	apps = slices.DeleteFunc(apps, func(a catalogRow) bool { return flathubSource(a.CatalogApp) == "" })
	res.Checked = len(apps)
	var mu sync.Mutex
	eachFlathub(s, apps, func(a catalogRow) {
		info, err := s.flathubApp(ctx, flathubSource(a.CatalogApp))
		changed := false
		if err == nil {
			changed, err = storeCatalogMeta(ctx, s.db, a.ID, info)
		}
		mu.Lock()
		res.Failed += btoi(err != nil)
		res.Updated += btoi(changed)
		mu.Unlock()
	})
	res.Requests = s.lookupRequestMeta(ctx)
	detail := fmt.Sprintf("checked %d, updated %d, failed %d, requests %d", res.Checked, res.Updated, res.Failed, res.Requests)
	return res, s.auditAction(context.WithoutCancel(ctx), actor, "catalog.refresh", "catalog", detail, nil)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// kickRequestMeta looks up new requests for Flatpaks outside the catalog
// after the check in that recorded them committed: at most one lookup runs
// and one waits, so a burst of check ins costs no more.
func (s *Server) kickRequestMeta() {
	if !s.metaKick.CompareAndSwap(false, true) {
		return // one waits already and will see the new rows
	}
	go func() {
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("request lookup panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			}
		}()
		s.lookupRequestMeta(s.lifeCtx(), "")
	}()
}

// lifeCtx is the server's lifetime context (Background), so work started
// by a request ends at shutdown; Background before Background runs.
func (s *Server) lifeCtx() context.Context {
	if c := s.life.Load(); c != nil {
		return *c
	}
	return context.Background()
}

// metaLookupTimeout bounds one lookupRequestMeta run, counted from when it
// holds metaLookup: a run waiting for another does not use up its time.
const metaLookupTimeout = 2 * time.Minute

// lockCtx takes mu, or gives up when ctx ends first.
// ponytail: polls TryLock; a channel semaphore if waits ever get hot.
func lockCtx(ctx context.Context, mu *sync.Mutex) bool {
	for !mu.TryLock() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	return true
}

// lookupRequestMeta looks up the Flatpaks of open requests from Flathub
// with the given meta_state (all open ones when none is given) and stores
// name, summary, developer and icon with them: found, not_found or error
// (an earlier result stays on error). It returns how many Flatpaks it
// looked up. Requests for other remotes are unchecked when recorded. A
// failed icon download keeps an icon stored earlier. Each run is bounded by
// metaLookupTimeout; one waiting for the lock gives up when ctx ends. One
// run at a time across all server instances. Flatpaks never looked up come
// first, then those looked up longest ago, so none starves behind the 500.
func (s *Server) lookupRequestMeta(ctx context.Context, states ...string) int {
	if !lockCtx(ctx, &s.metaLookup) {
		return 0
	}
	defer s.metaLookup.Unlock()
	unlock, err := clusterLock(ctx, s.db, lockCatalogLookup, metaLookupTimeout)
	if err != nil {
		s.metaKick.Store(false) // the next check in kicks a new lookup
		if !errors.Is(err, errLockBusy) && ctx.Err() == nil {
			s.log.Warn("request lookup", "err", err)
		}
		return 0
	}
	defer unlock()
	s.metaKick.Store(false) // rows from here on are seen by this run
	ctx, cancel := context.WithTimeout(ctx, metaLookupTimeout)
	defer cancel()
	rows, err := s.db.Query(ctx, `SELECT flatpak FROM catalog_requests WHERE flatpak <> '' AND remote IN ('', 'flathub') AND status = 'pending'
		AND (cardinality($1::text[]) = 0 OR meta_state = ANY($1))
		GROUP BY flatpak ORDER BY min(coalesce(meta_at, '-infinity')), flatpak LIMIT 500`, append([]string{}, states...))
	if err != nil {
		s.log.Warn("request lookup", "err", err)
		return 0
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		s.log.Warn("request lookup", "err", err)
		return 0
	}
	eachFlathub(s, ids, func(id string) {
		info, err := s.flathubApp(ctx, id)
		var q string
		switch {
		case err == nil:
			q = `UPDATE catalog_requests SET meta_state='found', meta_name=$2, meta_summary=$3, meta_developer=$4, meta_icon=coalesce($5, meta_icon), meta_at=now()
						WHERE flatpak=$1 AND remote IN ('', 'flathub') AND status='pending'`
		case errors.Is(err, errFlathubNoApp):
			q = `UPDATE catalog_requests SET meta_state='not_found', meta_name='', meta_summary='', meta_developer='', meta_icon=NULL, meta_at=now()
						WHERE flatpak=$1 AND remote IN ('', 'flathub') AND status='pending'`
		default: // Flathub down: retried by iconLoop; an earlier result stays
			q = `UPDATE catalog_requests SET meta_state='error', meta_at=now()
						WHERE flatpak=$1 AND remote IN ('', 'flathub') AND status='pending' AND meta_state IN ('', 'error')`
		}
		args := []any{id}
		if err == nil {
			args = append(args, info.App.Name, info.App.Summary, info.Developer, info.Icon)
		}
		if _, err := s.db.Exec(context.WithoutCancel(ctx), q, args...); err != nil {
			s.log.Warn("request lookup", "err", err)
		}
	})
	return len(ids)
}

// requestIcon serves the Flathub icon stored with a request (console;
// pageFor checks the device against tenant and scope).
func (s *Server) requestIcon(w http.ResponseWriter, r *http.Request, _ session) {
	var png []byte
	if err := s.db.QueryRow(r.Context(), `SELECT meta_icon FROM catalog_requests WHERE id=$1 AND device_id=$2 AND meta_icon IS NOT NULL`,
		r.PathValue("rid"), r.PathValue("id")).Scan(&png); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, no-cache") // a refresh may change it under the same URL
	_, _ = w.Write(png)
}

// catalogIcon serves an app icon to the console: apps of the session's
// tenant and shared ones.
func (s *Server) catalogIcon(w http.ResponseWriter, r *http.Request, sess session) {
	cond, args := appVisibleCond(sess, 1)
	var png []byte
	if err := s.db.QueryRow(r.Context(), `SELECT icon FROM catalog_apps a WHERE slug=$1 AND icon IS NOT NULL AND `+cond,
		append([]any{r.PathValue("id")}, args...)...).Scan(&png); err != nil {
		http.NotFound(w, r)
		return
	}
	writeIcon(w, png)
}

// deviceCatalogIcon serves an app icon to an agent: an enabled app its
// tenant may see (its own and shared ones) or one of its requests. One
// query, no catalog resolution: a burst after a refresh stays cheap, and an
// icon tells no more than the app's name the console shows the tenant.
func (s *Server) deviceCatalogIcon(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	device, _ := ctx.Value(deviceKey).(string)
	var png []byte
	err := s.db.QueryRow(ctx, `SELECT a.icon FROM catalog_apps a JOIN devices d ON d.id=$1
		WHERE a.slug=$2 AND a.icon IS NOT NULL AND (
			a.enabled AND (a.tenant_id = d.tenant_id OR a.tenant_id = 1 AND a.shared)
			OR EXISTS(SELECT 1 FROM catalog_requests q WHERE q.device_id=$1 AND q.app=a.slug))`, device, r.PathValue("id")).Scan(&png)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.failAPI(w, err)
		return
	}
	writeIcon(w, png)
}

func writeIcon(w http.ResponseWriter, png []byte) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(png)
}

func (s *Server) catalogRemotes(ctx context.Context, q querier) ([]api.CatalogRemote, error) {
	rows, err := q.Query(ctx, `SELECT name, url, title, state, catalog_only, signature, seq FROM catalog_remotes ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[api.CatalogRemote])
}

// maxOpenFlatpakRequests bounds a device's open requests for Flatpaks
// outside the catalog (each is looked up on Flathub).
const maxOpenFlatpakRequests = 20

// recordNewAppRequest stores a request for a Flatpak outside the catalog,
// from Flathub or another allowed remote. Apps already in the catalog and
// open requests are not recorded again. It reports whether it recorded one.
func recordNewAppRequest(ctx context.Context, tx pgx.Tx, deviceID string, r api.AppRequest, catalog *api.Catalog) (bool, error) {
	remote := r.Remote
	if remote == "" {
		remote = "flathub"
	}
	// stored as sent: a longer one would be cut and slip past the duplicate check
	if len(r.Flatpak) > 255 || len(remote) > 64 || !api.ValidFlatpakID(r.Flatpak) || !api.ValidRemoteName(remote) {
		return false, nil
	}
	allowed := remote == "flathub" && len(catalog.Remotes) == 0
	for _, rem := range catalog.Remotes {
		allowed = allowed || (rem.Name == remote && rem.State == "allowed")
	}
	have := catalog.Flatpaks(remote) // the device's apps and the requesting user's own
	if sec := userSection(catalog, r.User); sec != nil {
		have = append(have, sec.Flatpaks(remote)...)
	}
	if !allowed || slices.Contains(have, r.Flatpak) {
		return false, nil
	}
	// open already, or too many open: every new one costs a Flathub lookup
	var skip bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_requests WHERE device_id=$1 AND flatpak=$2 AND status='pending')
		OR (SELECT count(*) FROM catalog_requests WHERE device_id=$1 AND flatpak <> '' AND status='pending') >= $3`,
		deviceID, r.Flatpak, maxOpenFlatpakRequests).Scan(&skip); err != nil || skip {
		return false, err
	}
	name := strings.TrimSpace(r.Name)
	if name == "" {
		name = r.Flatpak
	}
	// the server looks the app up on Flathub after the commit (kickRequestMeta):
	// pending until then, unchecked for other remotes. A lookup of the same
	// Flatpak from the last day is taken over instead of asking Flathub again.
	if _, err := tx.Exec(ctx, `INSERT INTO catalog_requests(device_id, flatpak, remote, app_name, username, note,
			meta_state, meta_name, meta_summary, meta_developer, meta_icon, meta_at)
		SELECT $1,$2,$3,$4,$5,$6, coalesce(m.meta_state, CASE WHEN $3='flathub' THEN '' ELSE 'unchecked' END),
			coalesce(m.meta_name, ''), coalesce(m.meta_summary, ''), coalesce(m.meta_developer, ''), m.meta_icon, m.meta_at
		FROM (SELECT 1) one LEFT JOIN LATERAL (SELECT meta_state, meta_name, meta_summary, meta_developer, meta_icon, meta_at
			FROM catalog_requests WHERE $3='flathub' AND flatpak=$2 AND remote IN ('', 'flathub') AND meta_state IN ('found', 'not_found')
			AND meta_at > now() - interval '1 day' ORDER BY meta_at DESC LIMIT 1) m ON TRUE`,
		deviceID, r.Flatpak, remote, truncate(name, 120), truncate(r.User, 64), truncate(r.Note, 500)); err != nil {
		return false, err
	}
	return true, audit(ctx, tx, "device:"+deviceID, "catalog.request", deviceID, r.Flatpak+" ("+remote+") for "+truncate(r.User, 64)+": "+truncate(r.Note, 200))
}
