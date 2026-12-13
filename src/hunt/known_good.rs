//! What a stock system ships with: the Autoruns "hide Microsoft entries"
//! idea, offline and for both systems, plus the analyst's own allow-list
//! (`--known-good <faramir csv>` from a clean host, the PersistenceSniper
//! `-DiffCSV` idea).
//!
//! A stock match never cancels a high-level rule: `mshta http://…` is
//! malicious wherever it sits. It only stops a medium or low rule from
//! making the row `candidate` on weak evidence, and it keeps the row in the
//! statistical null, where it belongs.

use std::collections::HashSet;
use std::path::Path;

use super::normalize::{DirFamily, Os, Row};
use crate::errors::FaramirError;

/// A stock entry: technique (empty = any), image name (empty = any) and the
/// folder families it is expected in (empty = any).
struct Stock {
    technique: &'static str,
    image: &'static str,
    families: &'static [DirFamily],
}

const SYS: &[DirFamily] = &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir];
const SYS_BARE: &[DirFamily] = &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir, DirFamily::Bare];

const WINDOWS_STOCK: &[Stock] = &[
    // Run / RunOnce values every Windows ships with
    Stock { technique: "registry_run_key", image: "securityhealthsystray.exe", families: SYS },
    Stock { technique: "registry_run_key", image: "onedrive.exe", families: &[DirFamily::UserLocalAppData, DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "onedrivesetup.exe", families: &[DirFamily::UserLocalAppData, DirFamily::System32, DirFamily::SysWow64] },
    Stock { technique: "registry_run_key", image: "vmtoolsd.exe", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "vboxtray.exe", families: SYS },
    Stock { technique: "registry_run_key", image: "ctfmon.exe", families: SYS },
    Stock { technique: "registry_run_key", image: "msedge.exe", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "chrome.exe", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "igfxtray.exe", families: SYS },
    Stock { technique: "registry_run_key", image: "hkcmd.exe", families: SYS },
    Stock { technique: "registry_run_key", image: "igfxpers.exe", families: SYS },
    Stock { technique: "registry_run_key", image: "rtkngui64.exe", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "ravcpl64.exe", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "wab.exe", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "msteams.exe", families: &[DirFamily::UserLocalAppData, DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "teams.exe", families: &[DirFamily::UserLocalAppData, DirFamily::ProgramFiles] },
    Stock { technique: "registry_run_key", image: "update.exe", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "registry_runonce_key", image: "rundll32.exe", families: SYS_BARE },
    Stock { technique: "registry_runonce_key", image: "mscoree.dll", families: SYS },
    Stock { technique: "registry_runonce_key", image: "wab.exe", families: &[DirFamily::ProgramFiles] },
    // Winlogon
    Stock { technique: "winlogon_shell_property", image: "explorer.exe", families: &[DirFamily::Bare, DirFamily::WindowsDir] },
    Stock { technique: "winlogon_userinit_property", image: "userinit.exe", families: SYS },
    Stock { technique: "safeboot_alternateshell", image: "cmd.exe", families: SYS_BARE },
    Stock { technique: "boot_execute", image: "autochk", families: &[DirFamily::Bare] },
    Stock { technique: "boot_execute", image: "autocheck", families: &[DirFamily::Bare] },
    Stock { technique: "screensaver", image: "", families: SYS },
    // services and drivers from the system folders
    Stock { technique: "windows_service", image: "svchost.exe", families: SYS },
    Stock { technique: "windows_service", image: "", families: SYS },
    // programs that are not Windows' and are installed in its folder on machines by the thousand
    Stock { technique: "windows_service", image: "sysmon64.exe", families: &[DirFamily::WindowsDir] },
    Stock { technique: "windows_service", image: "sysmon.exe", families: &[DirFamily::WindowsDir] },
    Stock { technique: "windows_service", image: "ccmexec.exe", families: &[DirFamily::WindowsDir] },
    Stock { technique: "registry_run_key", image: "logilda.dll", families: &[DirFamily::System32] },
    // (a value the hive lost and no key names: stock by its folder and its name, as a service is)
    Stock { technique: "deleted_registry_persistence", image: "", families: SYS },
    // what Windows 10 and 11 leave for a service to run when it fails, and for the next logon after OneDrive updates itself
    Stock { technique: "service_failure_command", image: "spectrum.exe", families: SYS },
    Stock { technique: "registry_runonce_key", image: "onedrivesetup.exe", families: &[DirFamily::UserLocalAppData] },
    // OneDrive installs itself in the profile of every user of Windows 10 and 11: its
    // shell extensions and COM servers in each `UsrClass.dat`, and the task that updates it
    Stock { technique: "com_object_hijacking", image: "filesyncshell64.dll", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "com_object_hijacking", image: "filesyncshell.dll", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "com_object_hijacking", image: "filecoauth.exe", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "com_object_hijacking", image: "filecoauthlib64.dll", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "com_object_hijacking", image: "filecoauthlib.dll", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "shell_extension___bho", image: "filesyncshell64.dll", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "shell_extension___bho", image: "filesyncshell.dll", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "scheduled_task", image: "onedrivestandaloneupdater.exe", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "scheduled_task__xml_", image: "onedrivestandaloneupdater.exe", families: &[DirFamily::UserLocalAppData] },
    Stock { technique: "servicedll_hijacking", image: "", families: SYS },
    Stock { technique: "scheduled_task", image: "", families: SYS },
    Stock { technique: "scheduled_task__xml_", image: "", families: SYS },
    Stock { technique: "active_setup_stubpath", image: "", families: SYS },
    Stock { technique: "app_paths", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir, DirFamily::ProgramFiles] },
    Stock { technique: "file_association_hijack", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir, DirFamily::ProgramFiles] },
    Stock { technique: "office_add-in", image: "", families: &[DirFamily::ProgramFiles] },
    Stock { technique: "shell_extension___bho", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir, DirFamily::ProgramFiles] },
    Stock { technique: "com_object_hijacking", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir, DirFamily::ProgramFiles] },
    Stock { technique: "com_treatas_redirect", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::WindowsDir, DirFamily::ProgramFiles] },
    Stock { technique: "credential_provider", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::ProgramFiles] },
    Stock { technique: "group_policy_extension_dll", image: "", families: SYS },
    Stock { technique: "time_provider_dll", image: "w32time.dll", families: SYS_BARE },
    Stock { technique: "time_provider_dll", image: "vmictimeprovider.dll", families: SYS_BARE },
    // LSA / SSP packages
    Stock { technique: "lsa_packages", image: "msv1_0", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "kerberos", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "wdigest", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "tspkg", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "pku2u", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "schannel", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "negoexts", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "cloudap", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "scecli", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "rassfm", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "kdcsvc", families: &[DirFamily::Bare] },
    Stock { technique: "lsa_packages", image: "livessp", families: &[DirFamily::Bare] },
    Stock { technique: "security_support_provider", image: "credssp.dll", families: SYS_BARE },
    Stock { technique: "security_support_provider", image: "msapsspc.dll", families: SYS_BARE },
    Stock { technique: "security_support_provider", image: "schannel.dll", families: SYS_BARE },
    Stock { technique: "security_support_provider", image: "msnsspc.dll", families: SYS_BARE },
    Stock { technique: "security_support_provider", image: "digest.dll", families: SYS_BARE },
    Stock { technique: "security_support_provider", image: "pwdssp.dll", families: SYS_BARE },
    Stock { technique: "security_support_provider", image: "credssp", families: &[DirFamily::Bare] },
    Stock { technique: "security_support_provider", image: "msapsspc", families: &[DirFamily::Bare] },
    Stock { technique: "security_support_provider", image: "schannel", families: &[DirFamily::Bare] },
    Stock { technique: "security_support_provider", image: "msnsspc", families: &[DirFamily::Bare] },
    Stock { technique: "security_support_provider", image: "digest", families: &[DirFamily::Bare] },
    Stock { technique: "security_support_provider", image: "pwdssp", families: &[DirFamily::Bare] },
    // network providers
    Stock { technique: "network_provider_dll", image: "ntlanman.dll", families: SYS_BARE },
    Stock { technique: "network_provider_dll", image: "drprov.dll", families: SYS_BARE },
    Stock { technique: "network_provider_dll", image: "davclnt.dll", families: SYS_BARE },
    Stock { technique: "network_provider_dll", image: "vmhgfs.dll", families: SYS_BARE },
    Stock { technique: "network_provider_dll", image: "nwprovau.dll", families: SYS_BARE },
    Stock { technique: "network_provider_dll", image: "ptprov.dll", families: SYS_BARE },
    // print monitors
    Stock { technique: "print_monitor_dll", image: "localspl.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "tcpmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "usbmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "wsdmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "appmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "localmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "pjlmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "lprmon.dll", families: SYS_BARE },
    Stock { technique: "print_monitor_dll", image: "msxpsinc.dll", families: SYS_BARE },
    // the native modules IIS installs: in System32\inetsrv, and the ASP.NET engine in the .NET Framework folders
    Stock { technique: "iis_module", image: "authanon.dll", families: SYS },
    Stock { technique: "iis_module", image: "authbas.dll", families: SYS },
    Stock { technique: "iis_module", image: "authcert.dll", families: SYS },
    Stock { technique: "iis_module", image: "authmap.dll", families: SYS },
    Stock { technique: "iis_module", image: "authmd5.dll", families: SYS },
    Stock { technique: "iis_module", image: "authsspi.dll", families: SYS },
    Stock { technique: "iis_module", image: "cachfile.dll", families: SYS },
    Stock { technique: "iis_module", image: "cachhttp.dll", families: SYS },
    Stock { technique: "iis_module", image: "cachtokn.dll", families: SYS },
    Stock { technique: "iis_module", image: "cachuri.dll", families: SYS },
    Stock { technique: "iis_module", image: "cgi.dll", families: SYS },
    Stock { technique: "iis_module", image: "compdyn.dll", families: SYS },
    Stock { technique: "iis_module", image: "compstat.dll", families: SYS },
    Stock { technique: "iis_module", image: "custerr.dll", families: SYS },
    Stock { technique: "iis_module", image: "defdoc.dll", families: SYS },
    Stock { technique: "iis_module", image: "diprestr.dll", families: SYS },
    Stock { technique: "iis_module", image: "dirlist.dll", families: SYS },
    Stock { technique: "iis_module", image: "filter.dll", families: SYS },
    Stock { technique: "iis_module", image: "iis_ssi.dll", families: SYS },
    Stock { technique: "iis_module", image: "iisetw.dll", families: SYS },
    Stock { technique: "iis_module", image: "iisfcgi.dll", families: SYS },
    Stock { technique: "iis_module", image: "iisfreb.dll", families: SYS },
    Stock { technique: "iis_module", image: "iisreqs.dll", families: SYS },
    Stock { technique: "iis_module", image: "iiswsock.dll", families: SYS },
    Stock { technique: "iis_module", image: "iprestr.dll", families: SYS },
    Stock { technique: "iis_module", image: "isapi.dll", families: SYS },
    Stock { technique: "iis_module", image: "logcust.dll", families: SYS },
    Stock { technique: "iis_module", image: "loghttp.dll", families: SYS },
    Stock { technique: "iis_module", image: "modrqflt.dll", families: SYS },
    Stock { technique: "iis_module", image: "protsup.dll", families: SYS },
    Stock { technique: "iis_module", image: "redirect.dll", families: SYS },
    Stock { technique: "iis_module", image: "static.dll", families: SYS },
    Stock { technique: "iis_module", image: "urlauthz.dll", families: SYS },
    Stock { technique: "iis_module", image: "validcfg.dll", families: SYS },
    Stock { technique: "iis_module", image: "warmup.dll", families: SYS },
    Stock { technique: "iis_module", image: "webdav.dll", families: SYS },
    Stock { technique: "iis_module", image: "webengine.dll", families: SYS },
    Stock { technique: "iis_module", image: "webengine4.dll", families: SYS },
    // netsh helpers
    Stock { technique: "netsh_helper_dll", image: "", families: SYS_BARE },
    // SSODL / misc
    Stock { technique: "shellserviceobjectdelayload", image: "webcheck", families: &[DirFamily::Bare] },
    Stock { technique: "shellserviceobjectdelayload", image: "", families: SYS },
    Stock { technique: "winlogon_notify_dll", image: "", families: SYS },
    Stock { technique: "terminal_server_startup_program", image: "rdpclip", families: &[DirFamily::Bare] },
    Stock { technique: "terminal_server_startup_program", image: "rdpclip.exe", families: SYS_BARE },
    Stock { technique: "startup_folder", image: "desktop.ini", families: &[] },
    Stock { technique: "startup_folder", image: "send to onenote.lnk", families: &[] },
    Stock { technique: "powershell_profile_script", image: "", families: &[DirFamily::System32, DirFamily::SysWow64, DirFamily::ProgramFiles] },
    Stock { technique: "image_file_execution_options", image: "vsjitdebugger.exe", families: &[] },
    Stock { technique: "image_file_execution_options", image: "", families: &[DirFamily::Bare] },
    Stock { technique: "windows_error_reporting_debugger", image: "vsjitdebugger.exe", families: &[] },
    Stock { technique: "aedebug_custom_debugger", image: "vsjitdebugger.exe", families: &[] },
    Stock { technique: "group_policy_script", image: "", families: SYS },
    // what the second pass over the catalogue added
    Stock { technique: "telemetry_controller_command", image: "compattelrunner.exe", families: SYS },
    Stock { technique: "telemetry_controller_command", image: "devicecensus.exe", families: SYS },
    Stock { technique: "accessibility_tool", image: "", families: SYS },
    Stock { technique: "dotnet_managed_debugger", image: "vsjitdebugger.exe", families: &[] },
    Stock { technique: "print_processor_dll", image: "", families: SYS_BARE },
];

/// Linux stock entries, matched on image name (or canonical command for the
/// crontab lines Debian and RHEL ship).
const LINUX_STOCK_IMAGES: &[(&str, &str)] = &[
    // cron.{hourly,daily,weekly,monthly} and cron.d from packages
    ("cron:", "0anacron"),
    ("cron:", "apt-compat"),
    ("cron:", "dpkg"),
    ("cron:", "logrotate"),
    ("cron:", "man-db"),
    ("cron:", "apport"),
    ("cron:", "bsdmainutils"),
    ("cron:", "cracklib-runtime"),
    ("cron:", "exim4-base"),
    ("cron:", "mlocate"),
    ("cron:", "plocate"),
    ("cron:", "locate"),
    ("cron:", "popularity-contest"),
    ("cron:", "sysstat"),
    ("cron:", "update-notifier-common"),
    ("cron:", "ubuntu-advantage-tools"),
    ("cron:", "google-chrome"),
    ("cron:", "aide"),
    ("cron:", "certbot"),
    ("cron:", "passwd"),
    ("cron:", "samba"),
    ("cron:", "debtags"),
    ("cron:", "mdadm"),
    ("cron:", "ntp"),
    ("cron:", "cloud-init"),
    ("cron:", "raid-check"),
    ("cron:", "rhsmd"),
    ("cron:", "mlocate.cron"),
    ("cron:", "0yum-daily.cron"),
    ("cron:", "0yum-hourly.cron"),
    ("cron:", "0hourly"),
    ("cron:", "unattended-upgrades"),
    ("cron:", "e2scrub_all"),
    ("cron:", "php"),
    ("cron:", "fstrim"),
    ("cron:", "sa1"),
    ("cron:", "sa2"),
    ("cron:", "debian-sa1"),
    ("cron:", "debian-sa2"),
    ("cron:", "command"),
    ("cron:", "["),
    ("cron:", "[["),
    ("cron:", "cd"),
    ("cron:", "nice"),
    ("cron:", "ionice"),
    ("cron:", "flock"),
    ("cron:", "chronic"),
    ("cron:", "run-parts"),
    ("cron:", "anacron"),
    ("cron:", "test"),
    ("cron:", "debsums"),
    ("cron:", "clamav-freshclam"),
    ("cron:", "freshclam"),
    ("cron:", "awstats"),
    ("cron:", "zfsutils-linux"),
    ("cron:", "snap"),
    ("cron:", "cinder"),
    ("cron:", "keystone"),
    ("cron:", "rkhunter"),
    ("cron:", "chkrootkit"),
    ("cron:", "lynis"),
    ("cron:", "spamassassin"),
    ("cron:", "ntpdate"),
    ("cron:", "ntpsec"),
    ("cron:", "sysstat-collect"),
    ("cron:", "sysstat-summary"),
    ("cron:", "sendmail"),
    ("cron:", "postfix"),
    ("cron:", "quota"),
    ("cron:", "tmpreaper"),
    ("cron:", "tmpwatch"),
    ("cron:", "prelink"),
    ("cron:", "makewhatis"),
    ("cron:", "rpm"),
    ("cron:", "yum-cron"),
    ("cron:", "dnf-automatic"),
    ("cron:", "atop"),
    ("cron:", "atop-rotate"),
    ("anacron:", "run-parts"),
    ("anacron:", "nice"),
    // apt hooks from packages
    ("apt:", "test"),
    ("apt:", "apt-listchanges"),
    ("apt:", "apt-listbugs"),
    ("apt:", "appstreamcli"),
    ("apt:", "dpkg-preconfigure"),
    ("apt:", "needrestart"),
    ("apt:", "apt-helper"),
    ("apt:", "unattended-upgrade"),
    ("apt:", "unattended-upgrades"),
    ("apt:", "apt-esm-hook"),
    ("apt:", "ua"),
    ("apt:", "pro"),
    ("apt:", "command-not-found"),
    ("apt:", "cnf-update-db"),
    ("apt:", "apt"),
    ("apt:", "etckeeper"),
    ("apt:", "update-motd-updates-available"),
    ("apt:", "apt-config"),
    ("apt:", "apport"),
    ("apt:", "snapd"),
    ("apt:", "gnome-software"),
    ("apt:", "packagekit"),
    ("apt:", "pkcon"),
    ("apt:", "debtags"),
    ("apt:", "dpkg"),
    ("apt:", "sh"),
    ("apt:", "true"),
    ("apt:", "false"),
    ("apt:", "flatpak"),
    ("apt:", "zfs"),
    ("apt:", "zsys"),
    ("apt:", "ldconfig"),
    ("apt:", "update-apt-xapian-index"),
    ("apt:", "apt-xapian-index"),
    ("apt:", "mandb"),
    ("apt:", "systemd-tmpfiles"),
    ("apt:", "pkg-config"),
    ("apt:", "pop-upgrade"),
    // udev helpers
    ("udev:", "systemd-run"),
    ("udev:", "watershed"),
    ("udev:", "udevadm"),
    ("udev:", "modprobe"),
    ("udev:", "kmod"),
    ("udev:", "alsactl"),
    ("udev:", "hdparm"),
    ("udev:", "ifup"),
    ("udev:", "ifdown"),
    ("udev:", "net.agent"),
    ("udev:", "pcmcia-socket-startup"),
    ("udev:", "pcmcia-check-broken-cis"),
    ("udev:", "hid2hci"),
    ("udev:", "fbdev-blacklist"),
    ("udev:", "vmware-usbarbitrator"),
    ("udev:", "google_nvme_id"),
    ("udev:", "google_oslogin_nss_cache"),
    ("udev:", "zfs"),
    ("udev:", "zed"),
    ("udev:", "mdadm"),
    ("udev:", "lvm"),
    ("udev:", "cryptsetup"),
    ("udev:", "dmsetup"),
    ("udev:", "multipath"),
    ("udev:", "kpartx"),
    ("udev:", "mtp-probe"),
    ("udev:", "usb_modeswitch"),
    ("udev:", "ec2nvme-nsid"),
    ("udev:", "ebsnvme-id"),
    ("udev:", "ec2udev-vbd"),
    ("udev:", "ec2udev-vcpu"),
    ("udev:", "sg_inq"),
    ("udev:", "scsi_id"),
    ("udev:", "ata_id"),
    ("udev:", "cdrom_id"),
    ("udev:", "v4l_id"),
    ("udev:", "dmi_memory_id"),
    ("udev:", "fido_id"),
    ("udev:", "iphone-set-info"),
    ("udev:", "ipod-set-info"),
    ("udev:", "libinput-device-group"),
    ("udev:", "tegra-gpu-boost"),
    ("udev:", "nvidia-sleep.sh"),
    ("udev:", "60-ipath.rules"),
    ("udev:", "hwclock-set"),
    ("udev:", "snapd"),
    // profile.d from packages
    ("shell:", "bash_completion.sh"),
    ("shell:", "apps-bin-path.sh"),
    ("shell:", "cedilla-portuguese.sh"),
    ("shell:", "gawk.sh"),
    ("shell:", "gawk.csh"),
    ("shell:", "vte-2.91.sh"),
    ("shell:", "vte.sh"),
    ("shell:", "im-config_wayland.sh"),
    ("shell:", "xdg_dirs_desktop_session.sh"),
    ("shell:", "01-locale-fix.sh"),
    ("shell:", "z97-byobu.sh"),
    ("shell:", "z99-cloud-locale-test.sh"),
    ("shell:", "z99-cloudinit-warnings.sh"),
    ("shell:", "debuginfod.sh"),
    ("shell:", "debuginfod.csh"),
    ("shell:", "lang.sh"),
    ("shell:", "lang.csh"),
    ("shell:", "which2.sh"),
    ("shell:", "which2.csh"),
    ("shell:", "vim.sh"),
    ("shell:", "vim.csh"),
    ("shell:", "colorls.sh"),
    ("shell:", "colorls.csh"),
    ("shell:", "colorgrep.sh"),
    ("shell:", "colorgrep.csh"),
    ("shell:", "colorxzgrep.sh"),
    ("shell:", "colorzgrep.sh"),
    ("shell:", "less.sh"),
    ("shell:", "less.csh"),
    ("shell:", "flatpak.sh"),
    ("shell:", "gnome-ssh-askpass.sh"),
    ("shell:", "gnome-ssh-askpass.csh"),
    ("shell:", "sh.local"),
    ("shell:", "csh.local"),
    ("shell:", "256term.sh"),
    ("shell:", "256term.csh"),
    ("shell:", "packagekit.sh"),
    ("shell:", "nix.sh"),
    // what the second pass over the catalogue added: scripts and helpers from packages
    ("sysv:", "acpid"),
    ("sysv:", "alsa-utils"),
    ("sysv:", "anacron"),
    ("sysv:", "apache2"),
    ("sysv:", "apache-htcacheclean"),
    ("sysv:", "apparmor"),
    ("sysv:", "apport"),
    ("sysv:", "atd"),
    ("sysv:", "auditd"),
    ("sysv:", "avahi-daemon"),
    ("sysv:", "binfmt-support"),
    ("sysv:", "bluetooth"),
    ("sysv:", "cgroupfs-mount"),
    ("sysv:", "chrony"),
    ("sysv:", "console-setup.sh"),
    ("sysv:", "cron"),
    ("sysv:", "cryptdisks"),
    ("sysv:", "cryptdisks-early"),
    ("sysv:", "cups"),
    ("sysv:", "cups-browsed"),
    ("sysv:", "dbus"),
    ("sysv:", "dns-clean"),
    ("sysv:", "docker"),
    ("sysv:", "exim4"),
    ("sysv:", "fail2ban"),
    ("sysv:", "functions"),
    ("sysv:", "gdm3"),
    ("sysv:", "grub-common"),
    ("sysv:", "halt"),
    ("sysv:", "haproxy"),
    ("sysv:", "hwclock.sh"),
    ("sysv:", "irqbalance"),
    ("sysv:", "iscsid"),
    ("sysv:", "kerneloops"),
    ("sysv:", "keyboard-setup.sh"),
    ("sysv:", "killall"),
    ("sysv:", "kmod"),
    ("sysv:", "lightdm"),
    ("sysv:", "lm-sensors"),
    ("sysv:", "lvm2"),
    ("sysv:", "lvm2-lvmpolld"),
    ("sysv:", "mariadb"),
    ("sysv:", "mdadm"),
    ("sysv:", "multipath-tools"),
    ("sysv:", "mysql"),
    ("sysv:", "netconsole"),
    ("sysv:", "network"),
    ("sysv:", "network-manager"),
    ("sysv:", "networking"),
    ("sysv:", "nfs-common"),
    ("sysv:", "nginx"),
    ("sysv:", "nmbd"),
    ("sysv:", "ntp"),
    ("sysv:", "open-iscsi"),
    ("sysv:", "open-vm-tools"),
    ("sysv:", "openvpn"),
    ("sysv:", "pcscd"),
    ("sysv:", "plymouth"),
    ("sysv:", "plymouth-log"),
    ("sysv:", "postfix"),
    ("sysv:", "postgresql"),
    ("sysv:", "pppd-dns"),
    ("sysv:", "procps"),
    ("sysv:", "redis-server"),
    ("sysv:", "rpcbind"),
    ("sysv:", "rsync"),
    ("sysv:", "rsyslog"),
    ("sysv:", "samba"),
    ("sysv:", "samba-ad-dc"),
    ("sysv:", "saned"),
    ("sysv:", "screen-cleanup"),
    ("sysv:", "sendmail"),
    ("sysv:", "single"),
    ("sysv:", "smartmontools"),
    ("sysv:", "smbd"),
    ("sysv:", "speech-dispatcher"),
    ("sysv:", "spice-vdagent"),
    ("sysv:", "ssh"),
    ("sysv:", "sudo"),
    ("sysv:", "sysstat"),
    ("sysv:", "tomcat9"),
    ("sysv:", "udev"),
    ("sysv:", "ufw"),
    ("sysv:", "unattended-upgrades"),
    ("sysv:", "uuidd"),
    ("sysv:", "whoopsie"),
    ("sysv:", "winbind"),
    ("sysv:", "x11-common"),
    ("sysv:", "xinetd"),
    ("motd:", "00-header"),
    ("motd:", "10-help-text"),
    ("motd:", "10-uname"),
    ("motd:", "50-motd-news"),
    ("motd:", "50-landscape-sysinfo"),
    ("motd:", "85-fwupd"),
    ("motd:", "88-esm-announce"),
    ("motd:", "90-updates-available"),
    ("motd:", "91-contract-ua-esm-status"),
    ("motd:", "91-release-upgrade"),
    ("motd:", "92-unattended-upgrades"),
    ("motd:", "95-hwe-eol"),
    ("motd:", "97-overlayroot"),
    ("motd:", "98-fsck-at-reboot"),
    ("motd:", "98-reboot-required"),
    ("network:", "000resolvconf"),
    ("network:", "00-netreport"),
    ("network:", "01-ifupdown"),
    ("network:", "04-iscsi"),
    ("network:", "10-ifcfg-rh-routes.sh"),
    ("network:", "11-dhclient"),
    ("network:", "20-chrony"),
    ("network:", "20-chrony-dhcp"),
    ("network:", "20-chrony-onoffline"),
    ("network:", "90-nm-cloud-setup.sh"),
    ("network:", "avahi-autoipd"),
    ("network:", "avahi-daemon"),
    ("network:", "bridge"),
    ("network:", "chrony"),
    ("network:", "clamav-freshclam-ifupdown"),
    ("network:", "debug"),
    ("network:", "ethtool"),
    ("network:", "hook-network-manager"),
    ("network:", "ifenslave"),
    ("network:", "mountnfs"),
    ("network:", "ntp"),
    ("network:", "ntpdate"),
    ("network:", "openssh-server"),
    ("network:", "openvpn"),
    ("network:", "postfix"),
    ("network:", "resolvconf"),
    ("network:", "resolved"),
    ("network:", "rfc3442-classless-routes"),
    ("network:", "samba"),
    ("network:", "systemd-timesyncd"),
    ("network:", "timesyncd"),
    ("network:", "ubuntu-fan"),
    ("network:", "upstart"),
    ("network:", "vlan"),
    ("network:", "wpasupplicant"),
    ("network:", "wpa_supplicant"),
    ("x11:", "20dbus_xdg-runtime"),
    ("x11:", "20flatpak"),
    ("x11:", "20x11-common_process-args"),
    ("x11:", "30x11-common_xresources"),
    ("x11:", "35x11-common_xhost-local"),
    ("x11:", "40x11-common_xsessionrc"),
    ("x11:", "50_check_unity_support"),
    ("x11:", "50x11-common_determine-startup"),
    ("x11:", "55gnome-session_gnomerc"),
    ("x11:", "60x11-common_localhost"),
    ("x11:", "60x11-common_xdg_path"),
    ("x11:", "70im-config_launch"),
    ("x11:", "75dbus_dbus-launch"),
    ("x11:", "90atk-adaptor"),
    ("x11:", "90gpg-agent"),
    ("x11:", "90qt-a11y"),
    ("x11:", "90x11-common_ssh-agent"),
    ("x11:", "95dbus_update-activation-env"),
    ("x11:", "99x11-common_start"),
    ("sysctl:", "systemd-coredump"),
    ("sysctl:", "apport"),
    ("sysctl:", "abrt-hook-ccpp"),
    ("shell:", "bash_completion"),
    ("shell:", "lesspipe"),
    ("shell:", "dircolors"),
    ("shell:", "ls"),
    ("shell:", "grep"),
    ("shell:", "fgrep"),
    ("shell:", "egrep"),
    ("shell:", "alert"),
    ("shell:", "umask"),
    ("shell:", "mesg"),
    ("shell:", "tty"),
    ("shell:", "export"),
    ("shell:", "shopt"),
    ("shell:", "setterm"),
    ("shell:", "stty"),
    ("shell:", "ulimit"),
    ("shell:", "unset"),
    ("shell:", "echo"),
    ("shell:", "printf"),
    ("shell:", "eval"),
    ("shell:", "case"),
    ("shell:", "if"),
    ("shell:", "fi"),
    ("shell:", "then"),
    ("shell:", "else"),
    ("shell:", "for"),
    ("shell:", "done"),
    ("shell:", "esac"),
    ("shell:", "source"),
    ("shell:", "."),
    ("shell:", "x-terminal-emulator"),
    ("shell:", "tput"),
    ("shell:", "pathmunge"),
    ("shell:", "uname"),
    ("shell:", "id"),
    ("shell:", "cat"),
    ("shell:", "conda"),
    ("shell:", "nvm"),
    ("shell:", "pyenv"),
    ("shell:", "rbenv"),
    ("shell:", "rvm"),
    ("shell:", "sdk"),
    ("shell:", "cargo"),
    ("shell:", "rustup"),
    ("shell:", "go"),
    ("shell:", "node"),
    ("shell:", "deno"),
    ("shell:", "bun"),
    ("shell:", "fzf"),
    ("shell:", "zoxide"),
    ("shell:", "starship"),
    ("shell:", "direnv"),
    ("shell:", "kubectl"),
    ("shell:", "gcloud"),
    ("shell:", "az"),
    ("shell:", "aws"),
    ("shell:", "oh-my-zsh.sh"),
    ("shell:", "oh-my-bash.sh"),
    ("shell:", "powerline"),
    ("shell:", "neofetch"),
    ("shell:", "screenfetch"),
    ("shell:", "fortune"),
    ("shell:", "cowsay"),
    ("shell:", "keychain"),
    ("shell:", "ssh-agent"),
    ("shell:", "gpg-agent"),
    ("shell:", "byobu"),
    ("shell:", "tmux"),
    ("shell:", "screen"),
    // XDG autostart from packages
    ("xdg:", "at-spi-bus-launcher"),
    ("xdg:", "gnome-keyring-daemon"),
    ("xdg:", "gnome-software"),
    ("xdg:", "gsd-"),
    ("xdg:", "im-launch"),
    ("xdg:", "nm-applet"),
    ("xdg:", "polkit-gnome-authentication-agent-1"),
    ("xdg:", "print-applet"),
    ("xdg:", "snap"),
    ("xdg:", "spice-vdagent"),
    ("xdg:", "start-pulseaudio-x11"),
    ("xdg:", "tracker-miner-fs-3"),
    ("xdg:", "tracker-miner-fs"),
    ("xdg:", "update-notifier"),
    ("xdg:", "user-dirs-update"),
    ("xdg:", "vmware-user-suid-wrapper"),
    ("xdg:", "vmware-user"),
    ("xdg:", "xdg-user-dirs-update"),
    ("xdg:", "xdg-user-dirs-gtk-update"),
    ("xdg:", "xfce4-"),
    ("xdg:", "xfsettingsd"),
    ("xdg:", "xscreensaver"),
    ("xdg:", "light-locker"),
    ("xdg:", "blueman-applet"),
    ("xdg:", "caribou"),
    ("xdg:", "deja-dup-monitor"),
    ("xdg:", "evolution-alarm-notify"),
    ("xdg:", "gnome-shell-overrides-migration.sh"),
    ("xdg:", "ibus-daemon"),
    ("xdg:", "orca-autostart"),
    ("xdg:", "pulseaudio"),
    ("xdg:", "pipewire"),
    ("xdg:", "zeitgeist-datahub"),
    ("xdg:", "org.gnome."),
    ("xdg:", "nautilus"),
    ("xdg:", "geoclue-demo-agent"),
    ("xdg:", "ubuntu-report-collect"),
    ("xdg:", "livepatch-notification"),
    ("xdg:", "gnome-initial-setup-copy-worker"),
    ("xdg:", "gnome-initial-setup-first-login"),
    ("xdg:", "kde"),
    ("xdg:", "plasma"),
    ("xdg:", "klipper"),
    ("xdg:", "kwalletd5"),
    ("xdg:", "baloo_file"),
    ("xdg:", "discord"),
    ("xdg:", "slack"),
    ("xdg:", "spotify"),
    ("xdg:", "dropbox"),
    ("xdg:", "nextcloud"),
    ("xdg:", "insync"),
    ("xdg:", "steam"),
    ("xdg:", "syncthing"),
    ("xdg:", "teams"),
    ("xdg:", "zoom"),
    ("xdg:", "1password"),
    ("xdg:", "keepassxc"),
    ("xdg:", "bitwarden"),
    ("xdg:", "cursor"),
    ("xdg:", "code"),
    ("xdg:", "signal-desktop"),
    ("xdg:", "telegram-desktop"),
    ("xdg:", "flameshot"),
    ("xdg:", "redshift"),
    ("xdg:", "copyq"),
    ("xdg:", "solaar"),
    ("xdg:", "variety"),
    ("xdg:", "conky"),
    ("xdg:", "albert"),
    ("xdg:", "ulauncher"),
    ("xdg:", "barrier"),
    ("xdg:", "synergy"),
    ("xdg:", "input-remapper-autoload"),
    // modules commonly auto-loaded
    ("kernel:", "loop"),
    ("kernel:", "lp"),
    ("kernel:", "rtc"),
    ("kernel:", "vboxguest"),
    ("kernel:", "vboxsf"),
    ("kernel:", "vboxvideo"),
    ("kernel:", "vmw_vsock_vmci_transport"),
    ("kernel:", "vmw_pvscsi"),
    ("kernel:", "vmxnet3"),
    ("kernel:", "virtio_net"),
    ("kernel:", "virtio_blk"),
    ("kernel:", "br_netfilter"),
    ("kernel:", "overlay"),
    ("kernel:", "nf_conntrack"),
    ("kernel:", "ip_vs"),
    ("kernel:", "ip_vs_rr"),
    ("kernel:", "ip_vs_wrr"),
    ("kernel:", "ip_vs_sh"),
    ("kernel:", "ip_tables"),
    ("kernel:", "iptable_nat"),
    ("kernel:", "iptable_filter"),
    ("kernel:", "xt_conntrack"),
    ("kernel:", "nf_nat"),
    ("kernel:", "bridge"),
    ("kernel:", "8021q"),
    ("kernel:", "bonding"),
    ("kernel:", "dummy"),
    ("kernel:", "tun"),
    ("kernel:", "fuse"),
    ("kernel:", "nvidia"),
    ("kernel:", "nvidia-drm"),
    ("kernel:", "nvidia-modeset"),
    ("kernel:", "nvidia-uvm"),
    ("kernel:", "zfs"),
    ("kernel:", "kvm"),
    ("kernel:", "kvm_intel"),
    ("kernel:", "kvm_amd"),
    ("kernel:", "vhost_net"),
    ("kernel:", "uinput"),
    ("kernel:", "snd-aloop"),
    ("kernel:", "v4l2loopback"),
    ("kernel:", "wireguard"),
    ("kernel:", "nbd"),
    ("kernel:", "dm_crypt"),
    ("kernel:", "dm-crypt"),
    ("kernel:", "dm_mod"),
    ("kernel:", "dm-mod"),
    ("kernel:", "sg"),
    ("kernel:", "st"),
    ("kernel:", "sunrpc"),
    ("kernel:", "nfs"),
    ("kernel:", "nfsd"),
    ("kernel:", "lockd"),
    ("kernel:", "rbd"),
    ("kernel:", "ceph"),
    ("kernel:", "iscsi_tcp"),
    ("kernel:", "ib_"),
    ("kernel:", "rdma_"),
    ("kernel:", "msr"),
    ("kernel:", "cpuid"),
    ("kernel:", "coretemp"),
    ("kernel:", "nct6775"),
    ("kernel:", "it87"),
    ("kernel:", "i2c-dev"),
    ("kernel:", "i2c_dev"),
    ("kernel:", "ipmi_devintf"),
    ("kernel:", "ipmi_si"),
    ("kernel:", "ipmi_msghandler"),
    ("kernel:", "acpi_ipmi"),
    ("kernel:", "ppdev"),
    ("kernel:", "parport_pc"),
    ("kernel:", "iTCO_wdt"),
    ("kernel:", "itco_wdt"),
    ("kernel:", "softdog"),
    ("kernel:", "btrfs"),
    ("kernel:", "xfs"),
    ("kernel:", "ext4"),
    ("kernel:", "vfat"),
    ("kernel:", "nls_"),
    ("kernel:", "sctp"),
    ("kernel:", "dccp"),
    ("kernel:", "tipc"),
    ("kernel:", "rds"),
    ("kernel:", "openvswitch"),
    ("kernel:", "geneve"),
    ("kernel:", "vxlan"),
    ("kernel:", "ipip"),
    ("kernel:", "gre"),
    ("kernel:", "ip_gre"),
    ("kernel:", "ip6_tables"),
    ("kernel:", "nft_"),
    ("kernel:", "nf_tables"),
    ("kernel:", "xt_"),
    ("kernel:", "cls_"),
    ("kernel:", "sch_"),
    ("kernel:", "act_"),
    ("kernel:", "ifb"),
    ("kernel:", "veth"),
    ("kernel:", "macvlan"),
    ("kernel:", "ipvlan"),
    ("kernel:", "vcan"),
    ("kernel:", "can"),
    ("kernel:", "usbhid"),
    ("kernel:", "hid_"),
    ("kernel:", "snd_"),
    ("kernel:", "snd-"),
    ("kernel:", "bluetooth"),
    ("kernel:", "btusb"),
    ("kernel:", "uvcvideo"),
    ("kernel:", "ath"),
    ("kernel:", "iwlwifi"),
    ("kernel:", "rtl"),
    ("kernel:", "r8169"),
    ("kernel:", "e1000"),
    ("kernel:", "e1000e"),
    ("kernel:", "igb"),
    ("kernel:", "ixgbe"),
    ("kernel:", "i40e"),
    ("kernel:", "mlx"),
    ("kernel:", "bnx"),
    ("kernel:", "tg3"),
    ("kernel:", "virtio"),
    ("kernel:", "hv_"),
    ("kernel:", "xen"),
    ("kernel:", "gve"),
    ("kernel:", "ena"),
    ("kernel:", "nvme"),
    ("kernel:", "ahci"),
    ("kernel:", "mptspi"),
    ("kernel:", "mpt3sas"),
    ("kernel:", "megaraid_sas"),
    ("kernel:", "hpsa"),
    ("kernel:", "smartpqi"),
    ("kernel:", "vmw_balloon"),
    ("kernel:", "vmwgfx"),
    ("kernel:", "efivarfs"),
    ("kernel:", "efivars"),
    ("kernel:", "configs"),
    ("kernel:", "tpm"),
    ("kernel:", "tpm_tis"),
    ("kernel:", "tpm_crb"),
    ("kernel:", "intel_rapl"),
    ("kernel:", "kvmgt"),
    ("kernel:", "vfio"),
    ("kernel:", "vfio_pci"),
    ("kernel:", "vfio-pci"),
    ("kernel:", "binfmt_misc"),
    ("kernel:", "autofs4"),
    ("kernel:", "cifs"),
    ("kernel:", "9p"),
    ("kernel:", "9pnet_virtio"),
    ("kernel:", "virtiofs"),
    ("kernel:", "squashfs"),
    ("kernel:", "isofs"),
    ("kernel:", "udf"),
    ("kernel:", "exfat"),
    ("kernel:", "ntfs3"),
    ("kernel:", "ntfs"),
    ("kernel:", "hfsplus"),
    ("kernel:", "f2fs"),
    ("kernel:", "nilfs2"),
    ("kernel:", "jfs"),
    ("kernel:", "reiserfs"),
    ("kernel:", "zram"),
    ("kernel:", "zswap"),
    ("kernel:", "lz4"),
    ("kernel:", "zstd"),
    ("kernel:", "crc32"),
    ("kernel:", "crct10dif"),
    ("kernel:", "aesni_intel"),
    ("kernel:", "aes_"),
    ("kernel:", "cryptd"),
    ("kernel:", "crypto_"),
    ("kernel:", "sha"),
    ("kernel:", "ghash"),
    ("kernel:", "algif_"),
    ("kernel:", "af_alg"),
    ("kernel:", "dm_multipath"),
    ("kernel:", "dm-multipath"),
    ("kernel:", "scsi_dh"),
    ("kernel:", "raid"),
    ("kernel:", "md_mod"),
    ("kernel:", "linear"),
    ("kernel:", "multipath"),
    ("kernel:", "drbd"),
    ("kernel:", "target_core_mod"),
    ("kernel:", "iscsi_target_mod"),
    ("kernel:", "ib_iser"),
    ("kernel:", "xt_set"),
    ("kernel:", "ip_set"),
    ("kernel:", "ipt_REJECT"),
    ("kernel:", "ipt_reject"),
    ("kernel:", "nf_reject_ipv4"),
    ("kernel:", "nf_defrag_ipv4"),
    ("kernel:", "ip6table_filter"),
    ("kernel:", "ip6table_nat"),
    ("kernel:", "nf_defrag_ipv6"),
    ("kernel:", "xt_MASQUERADE"),
    ("kernel:", "xt_masquerade"),
    ("kernel:", "xt_addrtype"),
    ("kernel:", "xt_comment"),
    ("kernel:", "xt_mark"),
    ("kernel:", "xt_nat"),
    ("kernel:", "xt_tcpudp"),
    ("kernel:", "xt_multiport"),
    ("kernel:", "xt_state"),
    ("kernel:", "xt_limit"),
    ("kernel:", "xt_owner"),
    ("kernel:", "xt_recent"),
    ("kernel:", "xt_hashlimit"),
    ("kernel:", "xt_physdev"),
    ("kernel:", "xt_statistic"),
    ("kernel:", "xt_cgroup"),
    ("kernel:", "xt_bpf"),
    ("kernel:", "xt_u32"),
    ("kernel:", "xt_string"),
    ("kernel:", "xt_length"),
    ("kernel:", "xt_tcpmss"),
    ("kernel:", "xt_ipvs"),
    ("kernel:", "xt_socket"),
    ("kernel:", "xt_TPROXY"),
    ("kernel:", "xt_tproxy"),
    ("kernel:", "xt_REDIRECT"),
    ("kernel:", "xt_redirect"),
    ("kernel:", "xt_LOG"),
    ("kernel:", "xt_log"),
    ("kernel:", "xt_NFLOG"),
    ("kernel:", "xt_nflog"),
    ("kernel:", "xt_CT"),
    ("kernel:", "xt_ct"),
    ("kernel:", "xt_conntrack"),
    ("kernel:", "xt_connmark"),
    ("kernel:", "xt_connlimit"),
    ("kernel:", "xt_policy"),
    ("kernel:", "xt_esp"),
    ("kernel:", "xt_ah"),
    ("kernel:", "xt_ipcomp"),
    ("kernel:", "xt_sctp"),
    ("kernel:", "xt_dccp"),
    ("kernel:", "xt_rpfilter"),
    ("kernel:", "xt_cluster"),
    ("kernel:", "xt_quota"),
    ("kernel:", "xt_time"),
    ("kernel:", "xt_iprange"),
    ("kernel:", "xt_pkttype"),
    ("kernel:", "xt_helper"),
    ("kernel:", "xt_devgroup"),
    ("kernel:", "xt_dscp"),
    ("kernel:", "xt_ecn"),
    ("kernel:", "xt_mac"),
    ("kernel:", "xt_nfacct"),
    ("kernel:", "xt_realm"),
    ("kernel:", "xt_HL"),
    ("kernel:", "xt_hl"),
    ("kernel:", "xt_DSCP"),
    ("kernel:", "xt_TCPMSS"),
    ("kernel:", "xt_tcpmss"),
    ("kernel:", "xt_SECMARK"),
    ("kernel:", "xt_secmark"),
    ("kernel:", "xt_CONNSECMARK"),
    ("kernel:", "xt_connsecmark"),
    ("kernel:", "xt_AUDIT"),
    ("kernel:", "xt_audit"),
    ("kernel:", "xt_CHECKSUM"),
    ("kernel:", "xt_checksum"),
    ("kernel:", "xt_CLASSIFY"),
    ("kernel:", "xt_classify"),
    ("kernel:", "xt_IDLETIMER"),
    ("kernel:", "xt_idletimer"),
    ("kernel:", "xt_LED"),
    ("kernel:", "xt_led"),
    ("kernel:", "xt_NETMAP"),
    ("kernel:", "xt_netmap"),
    ("kernel:", "xt_NFQUEUE"),
    ("kernel:", "xt_nfqueue"),
    ("kernel:", "xt_RATEEST"),
    ("kernel:", "xt_rateest"),
    ("kernel:", "xt_TEE"),
    ("kernel:", "xt_tee"),
    ("kernel:", "xt_TRACE"),
    ("kernel:", "xt_trace"),
    ("kernel:", "xt_cpu"),
];

const LINUX_STOCK_CANON_SUBSTRINGS: &[&str] = &[
    "run-parts --report /etc/cron.hourly",
    "run-parts --report /etc/cron.daily",
    "run-parts --report /etc/cron.weekly",
    "run-parts --report /etc/cron.monthly",
    "test -x /usr/sbin/anacron",
    "root all=(all) all",
    "root all=(all:all) all",
    "%sudo all=(all:all) all",
    "%sudo all=(all) all",
    "%admin all=(all) all",
    "%wheel all=(all) all",
    "%wheel all=(all:all) all",
    "%google-sudoers all=(all:all) nopasswd:all",
    "%google-sudoers all=(all) nopasswd:all",
    "ubuntu all=(all) nopasswd:all",
    "ec2-user all=(all) nopasswd: all",
    "ec2-user all=(all) nopasswd:all",
    "admin all=(all) nopasswd:all",
    "vagrant all=(all) nopasswd: all",
    "vagrant all=(all) nopasswd:all",
    "centos all=(all) nopasswd: all",
    "centos all=(all) nopasswd:all",
    "rocky all=(all) nopasswd: all",
    "almalinux all=(all) nopasswd: all",
    "debian all=(all) nopasswd: all",
    "cloud-user all=(all) nopasswd: all",
    "opc all=(all) nopasswd: all",
    "azureuser all=(all) nopasswd:all",
    "fedora all=(all) nopasswd: all",
    "defaults env_reset",
    "defaults mail_badpass",
    "defaults secure_path=",
    "defaults use_pty",
    "defaults !visiblepw",
    "defaults always_set_home",
    "defaults match_group_by_gid",
    "defaults always_query_group_plugin",
    "defaults env_keep += \"colors displ",
    "defaults env_keep += \"mail ps1 ps2",
    "defaults env_keep += \"lc_",
    "defaults env_keep += \"lang",
    "defaults env_keep += \"ls_colors",
    "defaults env_keep += \"home",
    "defaults requiretty",
    "defaults !requiretty",
    "defaults logfile=/var/log/sudo",
    "defaults lecture=",
    "defaults passwd_tries",
    "defaults timestamp_timeout=",
    "defaults insults",
    "defaults pwfeedback",
    "defaults editor=",
    "defaults umask",
    "defaults use_pty",
    "defaults log_",
    "defaults:",
];

/// What [`stock_reason`] says of a row that is stock only by where it is: its
/// technique and its folder (a service in System32), with no name in the stock
/// list that says which one. Whoever can write there can put anything there,
/// so the folder vouches only for a file Windows ships under that name
/// ([`windows_ships`]): `coreupdater.exe` in System32 is in the folder of the
/// system and is not the system's.
pub const STOCK_FOLDER: &str = "stock Windows folder";

/// The names of the programs, libraries and drivers a clean Windows has on its
/// disk: 12,115 names, lower case, from the file listings of clean installs of
/// Windows 8 to 11 and Windows Server 2012 R2 to 2025 that Andrew Rathbun
/// publishes as VanillaWindowsReference (MIT licence,
/// <https://github.com/AndrewRathbun/VanillaWindowsReference>): its
/// `UniqueNames` set of September 2024 and the listings of Windows 11 24H2,
/// Server 2012 R2 and Server 2025. A name, not a file: it says that Windows
/// has a file called so, and nothing of the file an entry points at.
static WINDOWS_NAMES: std::sync::LazyLock<std::collections::HashSet<&'static str>> = std::sync::LazyLock::new(|| include_str!("clean/windows_names.txt").lines().map(str::trim).filter(|l| !l.is_empty()).collect());

/// The kinds of file the list has names of.
pub const SHIPPED_KINDS: &[&str] = &[".exe", ".dll", ".sys", ".cpl", ".ocx", ".scr", ".drv", ".ax", ".com", ".tsp", ".acm", ".efi"];

/// Names of Windows that are in no listing of a clean install, because an
/// update brings them later: `failover.exe` is the program of the task
/// `\Microsoft\Windows\UpdateOrchestrator\UUS Failover Task`.
const WINDOWS_NAMES_ALSO: &[&str] = &["failover.exe"];

/// Libraries and controls Microsoft Office and the Visual Basic runtime install
/// in the system folders: Forms 2.0 and the common controls. Not Windows', and
/// on every machine that has Office.
pub const OFFICE_PUTS_THERE: &[&str] = &["fm20.dll", "fm20enu.dll", "mscomctl.ocx", "mscomct2.ocx", "comdlg32.ocx", "msflxgrd.ocx", "mswinsck.ocx", "richtx32.ocx", "tabctl32.ocx"];

/// Whether a clean Windows has a file of this name (given with its extension,
/// in any case).
pub fn windows_ships(name: &str) -> bool {
    let name = name.to_lowercase();
    WINDOWS_NAMES.contains(name.as_str()) || WINDOWS_NAMES_ALSO.contains(&name.as_str())
}

/// What [`stock_reason`] says of what a package manager leaves while it works.
pub const PACKAGE_LEFTOVER: &str = "temporary file of the package manager";

/// Whether a row is the trace of a file a package manager writes beside the
/// one it installs and deletes when it is done: `cron.daily/mdadm.dpkg-new`,
/// `x.dpkg-tmp`, `x.ucftmp`, `x.rpmnew`, the `sedXXXXXX` of a script that
/// edits a file in place. A deleted file of a persistence location is worth a
/// look; these are deleted by the hundred at every installation.
pub fn package_leftover(row: &Row) -> bool {
    if row.os != Os::Linux || row.technique != "file" {
        return false;
    }
    let path = row.raw_lower.split(" (").next().unwrap_or("").trim();
    let name = path.rsplit('/').next().unwrap_or("");
    const ENDS: &[&str] = &[".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist", ".dpkg-bak", ".dpkg-remove", ".dpkg-backup", ".ucftmp", ".ucf-new", ".ucf-old", ".ucf-dist", ".pam-new", ".pam-old", ".rpmnew", ".rpmsave", ".rpmorig"];
    // (and a file of the tree the packages own that was replaced by another, as an
    // upgrade does it, or of which only the name is left)
    let package_tree = ["/lib/", "/usr/lib/", "/usr/share/"].iter().any(|t| path.starts_with(t));
    let replaced = row.raw_lower.contains("replaced by rename") || row.raw_lower.contains("content not recovered") || row.raw_lower.contains("content blocks reused");
    ENDS.iter().any(|e| name.ends_with(e)) || (name.len() == 9 && name.starts_with("sed") && name[3..].bytes().all(|b| b.is_ascii_alphanumeric())) || (package_tree && replaced)
}

/// What [`stock_reason`] says of an instance of a per-user service.
pub const PER_USER_SERVICE: &str = "per-user service of Windows";

/// The services Windows 10 and 11 make a copy of for every user that logs on,
/// named after the template and the logon (`CDPUserSvc_8620f6`), and delete
/// when the user logs off (Microsoft, "Per-user services in Windows").
const PER_USER_SERVICES: &[&str] = &[
    "aarsvc", "bcastdvruserservice", "bluetoothuserservice", "captureservice", "cbdhsvc", "cdpusersvc", "cloudbackuprestoresvc", "consentuxusersvc", "credentialenrollmentmanagerusersvc",
    "deviceassociationbrokersvc", "devicepickerusersvc", "devicesflowusersvc", "messagingservice", "npsmsvc", "onesyncsvc", "p9rdrservice", "penservice", "pimindexmaintenancesvc",
    "printworkflowusersvc", "udkusersvc", "unistoresvc", "userdatasvc", "webthreatdefusersvc", "wpnuserservice",
];

/// Whether a name is an instance of a per-user service: one of the templates,
/// `_`, and four to eight hexadecimal digits.
pub fn per_user_service_name(name: &str) -> bool {
    let name = name.to_lowercase();
    name.rsplit_once('_').is_some_and(|(base, id)| PER_USER_SERVICES.contains(&base) && (4..=8).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a row is the key of an instance of a per-user service: a service
/// whose key, in where the row was read from, has such a name.
pub fn per_user_service_instance(row: &Row) -> bool {
    row.technique == "windows_service" && row.location.split("\\services\\").nth(1).is_some_and(|rest| per_user_service_name(rest.split(['\\', ',', ' ']).next().unwrap_or("")))
}

/// Whether a row's image is a program, library or driver under a name no clean
/// Windows has. A name of another kind (a script, a document), or none, is
/// neither shipped nor not.
pub fn name_windows_does_not_ship(row: &Row) -> bool {
    SHIPPED_KINDS.contains(&row.image_ext.as_str()) && !windows_ships(&row.image_name) && !OFFICE_PUTS_THERE.contains(&row.image_name.to_lowercase().as_str())
}

/// The lines of a shell profile the parser brings because of what they do
/// (history turned off, a tool shadowed, a library preloaded): their first
/// word (`export`, `unset`, `alias`) is the language, and says nothing of them.
const SHELL_LINES_JUDGED: &[&str] = &["shell:history_tampering", "shell:tool_shadowing_alias", "shell:library_preload_hook", "shell:credential_harvesting_function"];

/// A line of sudoers is in a file the system or the image of a cloud writes
/// (`/etc/sudoers` itself, `90-cloud-init-users`, `google_sudoers`, `waagent`,
/// `vagrant`), or its file is not known. The file is in the row
/// (`Sudoers [/etc/sudoers.d/x line 2]: …`) or in where the row was read from.
pub fn sudoers_file_of_an_image(row: &Row) -> bool {
    let named = |text: &str| ["cloud-init", "/google", "waagent", "vagrant", "installer", "/etc/sudoers line", "/etc/sudoers]"].iter().any(|f| text.contains(f)) || text.ends_with("/sudoers");
    let known = row.raw_lower.contains("[/") || row.location.contains("sudoers");
    !known || named(&row.raw_lower) || named(&row.location)
}

/// A managed module of IIS is a .NET type, not a file: the ones ASP.NET puts in
/// the configuration are `System.Web.*` and `System.ServiceModel.*` (forms
/// authentication, session state, URL routing...).
fn managed_iis_module_of_the_framework(row: &Row) -> bool {
    managed_iis_module(row) && ["system.web.", "system.servicemodel."].iter().any(|ns| row.command_lower.starts_with(ns))
}

/// A row of IIS that names a .NET type (`Contoso.Web.Hooks.RequestTap,
/// Contoso.Web.Hooks`) and not a library: no folder in it, and no `.dll`.
pub fn managed_iis_module(row: &Row) -> bool {
    row.technique == "iis_module" && !row.command_lower.trim().is_empty() && !row.command_lower.contains('\\') && row.image_ext != ".dll"
}

/// A row of IIS that names a library: a native module, loaded into every
/// worker process.
pub fn native_iis_module(row: &Row) -> bool {
    row.technique == "iis_module" && !row.image_name.is_empty() && !managed_iis_module(row)
}

/// The library is one of the native modules IIS installs, by its name alone
/// (the folder is another rule's to read).
pub fn iis_installs_module(name: &str) -> bool {
    WINDOWS_STOCK.iter().any(|s| s.technique == "iis_module" && s.image == name)
}

/// A managed module in a namespace that is the .NET Framework's or
/// Microsoft's: `System.Web.*`, `System.ServiceModel.*`, `Microsoft.*`.
pub fn managed_iis_module_of_microsoft(row: &Row) -> bool {
    managed_iis_module(row) && ["system.web.", "system.servicemodel.", "microsoft."].iter().any(|ns| row.command_lower.trim_start().starts_with(ns))
}

/// What a handler of IIS runs, lowercase: the part of its row after the
/// requests it answers (`*.aspx -> system.web.ui.pagehandlerfactory`).
fn iis_handler_runs(row: &Row) -> &str {
    row.command_lower.rsplit_once(" -> ").map(|x| x.1).unwrap_or(&row.command_lower).trim()
}

/// A handler of IIS that names a .NET type, not a program or a library.
pub fn managed_iis_handler(row: &Row) -> bool {
    let runs = iis_handler_runs(row);
    row.technique == "iis_handler" && !runs.is_empty() && !runs.contains('\\') && ![".dll", ".exe"].contains(&row.image_ext.as_str())
}

/// A handler of IIS that is the .NET Framework's or Microsoft's: a managed
/// type of `System.*` or `Microsoft.*`, or one of the two ISAPI libraries IIS
/// answers pages with (`aspnet_isapi.dll` of ASP.NET, `asp.dll` of classic
/// ASP), in a folder of Windows.
pub fn iis_handler_of_microsoft(row: &Row) -> bool {
    if row.technique != "iis_handler" {
        return false;
    }
    if managed_iis_handler(row) {
        return ["system.", "microsoft."].iter().any(|ns| iis_handler_runs(row).starts_with(ns));
    }
    iis_page_library(row) && matches!(row.family, DirFamily::WindowsDir | DirFamily::System32 | DirFamily::SysWow64)
}

/// The ISAPI libraries that run a file as a page: ASP.NET's and classic ASP's.
fn iis_page_library(row: &Row) -> bool {
    ["aspnet_isapi.dll", "asp.dll"].contains(&row.image_name.as_str())
}

/// A handler of IIS that is habitual: the .NET Framework's or Microsoft's, on
/// requests of its own. The engine that runs pages given to any other file
/// type is not: it is judged like any entry written when it was.
pub fn stock_iis_handler(row: &Row) -> bool {
    iis_handler_of_microsoft(row) && !(iis_handler_runs_pages(row) && !iis_handler_answers_pages(row))
}

/// File types the page engines of IIS answer on a server as it is installed.
const IIS_PAGE_EXT: &[&str] = &["aspx", "ashx", "asmx", "axd", "svc", "rem", "soap", "aspq", "cshtm", "cshtml", "vbhtm", "vbhtml", "xamlx", "xoml", "rules", "asp", "asa", "cer", "cdx"];

/// Are the requests of this handler the ones a page engine is installed for:
/// a file type of pages, or the requests with no extension (`*.`)?
pub fn iis_handler_answers_pages(row: &Row) -> bool {
    let path = iis_handler_path(row);
    path == "*." || path.rsplit_once('.').is_some_and(|(_, ext)| IIS_PAGE_EXT.contains(&ext)) || certificate_enrolment_page(row)
}

/// The web enrolment of Active Directory Certificate Services: its application
/// (`CertSrv`) gives the certificate files it serves (`*.crl`, `*.p7b`) to
/// classic ASP, as the role is installed. Only there, and only for `asp.dll`.
fn certificate_enrolment_page(row: &Row) -> bool {
    let path = iis_handler_path(row);
    row.image_name == "asp.dll" && (path == "*.crl" || path == "*.p7b") && row.location.ends_with("/certsrv]")
}

/// The requests a handler of IIS answers, as its row says them before the
/// arrow (`*.png -> ...`), lowercase.
pub fn iis_handler_path(row: &Row) -> &str {
    row.command_lower.rsplit_once(" -> ").map(|x| x.0.trim()).unwrap_or("")
}

/// The engine of ASP.NET that runs a file as a page, a handler or a web service.
pub fn iis_handler_runs_pages(row: &Row) -> bool {
    row.technique == "iis_handler"
        && (["system.web.ui.pagehandlerfactory", "system.web.ui.simplehandlerfactory", "system.web.services.protocols.webservicehandlerfactory", "system.web.script.services.scripthandlerfactory"].iter().any(|t| iis_handler_runs(row).starts_with(t))
            || iis_page_library(row))
}

/// What OneDrive leaves in RunOnce after it updates itself, on Windows 10 and 11:
/// `cmd.exe /q /c del /q "<profile>\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"`
/// (or `StandaloneUpdater`). It deletes its own installer and nothing else.
fn onedrive_cleanup_after_an_update(row: &Row) -> bool {
    let c = row.command_lower.as_str();
    row.technique == "registry_runonce_key"
        && c.contains("cmd.exe /q /c del /q \"")
        && (c.ends_with("\\appdata\\local\\microsoft\\onedrive\\update\\onedrivesetup.exe\"") || c.ends_with("\\appdata\\local\\microsoft\\onedrive\\standaloneupdater\\onedrivesetup.exe\""))
        && !c.contains('&')
        && !c.contains('|')
}

/// Why a row counts as stock, or none.
pub fn stock_reason(row: &Row) -> Option<&'static str> {
    match row.os {
        Os::Windows => {
            // the LSA rows carry one technique per value; the stock list names them as one
            let technique = if row.technique.starts_with("lsa_") && row.technique.ends_with(['s', '_']) && row.technique.contains("_packages") { "lsa_packages" } else { row.technique.as_str() };
            if per_user_service_instance(row) {
                return Some(PER_USER_SERVICE);
            }
            if managed_iis_module_of_the_framework(row) || stock_iis_handler(row) || onedrive_cleanup_after_an_update(row) {
                return Some("stock Windows entry");
            }
            let mut by_folder = false;
            for s in WINDOWS_STOCK {
                if !s.technique.is_empty() && s.technique != technique {
                    continue;
                }
                if !s.image.is_empty() && s.image != row.image_name {
                    continue;
                }
                if !s.families.is_empty() && !s.families.contains(&row.family) {
                    continue;
                }
                // (the updater of the applications built on Squirrel is `Update.exe` in the
                // folder of each: the name alone is anybody's, what it is asked to start is not)
                if s.image == "update.exe" && !row.command_lower.contains("--processstart") {
                    continue;
                }
                // an entry known by its name is said first, wherever it is in the list
                if !s.image.is_empty() {
                    return Some("stock Windows entry");
                }
                // the folder vouches for a name the system has, not for any name in it
                // (in its own folders, or with no folder at all: what is installed in Program Files has its maker's names)
                by_folder |= !(SYS_BARE.contains(&row.family) && name_windows_does_not_ship(row));
            }
            by_folder.then_some(STOCK_FOLDER)
        }
        Os::Linux => {
            if package_leftover(row) {
                return Some(PACKAGE_LEFTOVER);
            }
            let canon_cmd = row.canon.split_once('|').map(|x| x.1).unwrap_or("");
            // A stock line is found as a line starts, not inside a longer word:
            // `sysadmin ALL=(ALL) NOPASSWD:ALL` is not `admin ALL=(ALL) NOPASSWD:ALL`.
            let at_a_start = |s: &str| canon_cmd.match_indices(s).any(|(i, _)| i == 0 || canon_cmd[..i].ends_with(|c: char| c.is_whitespace() || c == ':'));
            // (the accounts the images of a cloud give sudo to are in the files those images write)
            let own_sudoers_file = row.technique.starts_with("sudoers:") && !sudoers_file_of_an_image(row);
            if !own_sudoers_file && LINUX_STOCK_CANON_SUBSTRINGS.iter().any(|s| at_a_start(s)) {
                return Some("stock Linux entry");
            }
            let name = row.image_name.as_str();
            for (prefix, image) in LINUX_STOCK_IMAGES {
                if SHELL_LINES_JUDGED.contains(&row.technique.as_str()) {
                    break;
                }
                // (the first word of a line of a profile is the language: it does not vouch
                // for a line that reaches into a scratch, hidden or home folder)
                if *prefix == "shell:" && matches!(*image, "export" | "unset" | "echo" | "eval" | "if" | "source" | "." | "cat") && ["/tmp", "/dev/shm", "/var/tmp", "/.", "/home/", "/root/"].iter().any(|f| row.command_lower.contains(f)) {
                    continue;
                }
                // (the helpers udev rules call are the system's when the rule is: a rule under /etc is the machine's own)
                if *prefix == "udev:" && row.location.contains("/etc/udev/") {
                    continue;
                }
                if !row.technique.starts_with(prefix) {
                    continue;
                }
                let hit = if image.ends_with('_') || image.ends_with('-') || image.ends_with('.') { name.starts_with(image) } else { name == *image };
                if hit && (row.family.is_system() || row.family == DirFamily::Etc || row.family == DirFamily::Bare || row.technique.starts_with("kernel:") || row.technique.starts_with("shell:") || row.technique.starts_with("xdg:")) {
                    return Some("stock Linux entry");
                }
            }
            // systemd units and timers from the package tree, running package binaries
            if row.technique.starts_with("systemd:") && row.family.is_system() && !row.location.contains("/etc/systemd/") && !row.location.contains("/.config/") {
                return Some("packaged systemd unit");
            }
            // periodic cron scripts and generators whose file lives in the package tree
            if matches!(row.technique.as_str(), "systemd:generator") && row.family.is_system() {
                return Some("packaged generator");
            }
            None
        }
        Os::Unknown => None,
    }
}

/// Entries something vouches for by identity: the clean reference hosts built
/// into the binary (`clean/windows.csv`, `clean/linux.csv`, what the lab's
/// stock Server 2016 and Ubuntu 22.04 hosts carried, measured by
/// `scripts/measure_clean.py`) and the analyst's own faramir CSVs from clean
/// hosts (`--known-good`). An entry here is `habitual` whatever its rules say:
/// a clean machine has it, so every reading of it is benign. The rules keep
/// their clause, add no points and give no state. (The stock pattern list
/// above is weaker: it is opinion, and a high rule overrides it.)
#[derive(Debug, Default, Clone)]
pub struct KnownGood {
    /// From the analyst's CSVs.
    canons: HashSet<String>,
    /// From the clean reference hosts.
    reference: HashSet<String>,
    pub files: usize,
    pub rows: usize,
    pub reference_rows: usize,
}

/// What the clean reference hosts were (the `REFERENCE_*` of `measured.rs`
/// describe the same collections).
pub const REFERENCE_REASON: &str = "on the clean reference hosts";
pub const CSV_REASON: &str = "in known-good CSV";

impl KnownGood {
    pub fn is_empty(&self) -> bool {
        self.canons.is_empty() && self.reference.is_empty()
    }

    pub fn contains(&self, row: &Row) -> bool {
        self.reason(row).is_some()
    }

    /// Why the entry is vouched for, when it is.
    pub fn reason(&self, row: &Row) -> Option<&'static str> {
        // the analyst's own CSV speaks first, the built-in reference after it
        if self.canons.contains(&row.canon) {
            Some(CSV_REASON)
        } else if self.reference.contains(&row.canon) {
            Some(REFERENCE_REASON)
        } else {
            None
        }
    }

    pub fn insert_canon(&mut self, canon: String) {
        self.canons.insert(canon);
    }

    /// Adds the clean reference hosts built into the binary.
    pub fn with_reference(mut self) -> Self {
        let mut errors = Vec::new();
        for (name, text) in [("clean/windows.csv", include_str!("clean/windows.csv")), ("clean/linux.csv", include_str!("clean/linux.csv"))] {
            let rdr = csv::ReaderBuilder::new().has_headers(true).flexible(true).from_reader(text.as_bytes());
            let mut set = HashSet::new();
            self.reference_rows += Self::read(name, rdr, &mut set, &mut errors);
            self.reference.extend(set);
        }
        debug_assert!(errors.is_empty(), "{errors:?}");
        self
    }

    /// Load every file; problems are returned, never fatal.
    pub fn load(paths: &[impl AsRef<Path>]) -> (KnownGood, Vec<FaramirError>) {
        let mut kg = KnownGood::default();
        let mut errors = Vec::new();
        for p in paths {
            let p = p.as_ref();
            let rdr = match csv::ReaderBuilder::new().has_headers(true).flexible(true).from_path(p) {
                Ok(r) => r,
                Err(e) => {
                    errors.push(FaramirError::HuntKnownGoodOpenFailed(format!("{}: {e}", p.display())));
                    continue;
                }
            };
            let mut set = HashSet::new();
            let n = Self::read(&p.display().to_string(), rdr, &mut set, &mut errors);
            kg.canons.extend(set);
            kg.files += 1;
            kg.rows += n;
            errors.push(FaramirError::HuntKnownGoodLoaded(format!("{}: {n} row(s)", p.display())));
        }
        (kg, errors)
    }

    /// Reads one faramir CSV (masstin's names, or the ten-column names of
    /// faramir 0.3 / caarea, or just `event_type,detail`) into a set of
    /// identities. Returns the rows read.
    fn read<R: std::io::Read>(name: &str, mut rdr: csv::Reader<R>, into: &mut HashSet<String>, errors: &mut Vec<FaramirError>) -> usize {
        {
            let p = name;
            let headers = rdr.headers().cloned().unwrap_or_default();
            // masstin's names (what faramir writes now) or the ten-column names of faramir 0.3 / caarea
            let col = |names: &[&str]| headers.iter().position(|h| names.iter().any(|n| h.trim().trim_matches('"').eq_ignore_ascii_case(n)));
            let (Some(ci_art), Some(ci_cmd)) = (col(&["event_type", "artifact"]), col(&["detail", "commandline"])) else {
                errors.push(FaramirError::HuntKnownGoodOpenFailed(format!("{}: no event_type/detail (or artifact/commandline) columns", p)));
                return 0;
            };
            let ci_host = col(&["dst_computer", "computer"]);
            let ci_parent = col(&["source_file", "log_filename", "parentprocessname"]);
            let ci_user = col(&["target_user_name", "target_username"]);
            let mut n = 0usize;
            for (i, rec) in rdr.records().enumerate() {
                let rec = match rec {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(FaramirError::HuntKnownGoodRowSkipped(format!("{} row {}: {e}", p, i + 2)));
                        continue;
                    }
                };
                let rec: csv::StringRecord = rec.iter().map(crate::csv_out::undefuse).collect();
                let Some(artifact) = rec.get(ci_art) else { continue };
                let cmd = rec.get(ci_cmd).unwrap_or("");
                let e = crate::event::Event {
                    timestamp: String::new(),
                    computer: ci_host.and_then(|c| rec.get(c)).unwrap_or("").to_string(),
                    artifact: artifact.to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: String::new(),
                    target_username: ci_user.and_then(|c| rec.get(c)).unwrap_or("").to_string(),
                    processname: String::new(),
                    commandline: Some(cmd.to_string()),
                    source_file: ci_parent.and_then(|c| rec.get(c)).unwrap_or("").to_string(),
                    ..Default::default()
                };
                let row = super::normalize::normalize(0, &e);
                into.insert(row.canon);
                n += 1;
            }
            n
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use crate::hunt::normalize::normalize;

    fn row(artifact: &str, cmd: &str, location: &str) -> Row {
        let e = Event {
            timestamp: String::new(),
            computer: "H".into(),
            artifact: artifact.into(),
            event_id: 0,
            pid: 0,
            subject_username: "User".into(),
            target_username: "User".into(),
            processname: String::new(),
            commandline: Some(cmd.into()),
            source_file: location.into(),
            ..Default::default()
        };
        normalize(0, &e)
    }

    #[test]
    fn windows_stock() {
        assert!(stock_reason(&row("windows:persistence:registry_run_key", "C:\\Windows\\system32\\SecurityHealthSystray.exe", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:registry_run_key", "\"C:\\Users\\bob\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:registry_run_key", "C:\\Users\\bob\\AppData\\Roaming\\OneDrive.exe", "")).is_none());
        // the installer OneDrive deletes at the next logon after it updates itself, and nothing that only looks like it
        let cleanup = "C:\\Windows\\system32\\cmd.exe /q /c del /q \"C:\\Users\\bob\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveSetup.exe\"";
        assert!(stock_reason(&row("windows:persistence:registry_runonce_key", cleanup, "")).is_some());
        assert!(stock_reason(&row("windows:persistence:registry_runonce_key", &format!("{cleanup} & C:\\Users\\Public\\x.exe"), "")).is_none());
        assert!(stock_reason(&row("windows:persistence:registry_runonce_key", "cmd.exe /q /c del /q \"C:\\Users\\Public\\OneDriveSetup.exe\"", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:windows_service", "C:\\Windows\\system32\\svchost.exe -k netsvcs", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:windows_service", "\"C:\\Program Files\\Vendor\\svc.exe\"", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:lsa_packages", "msv1_0", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:lsa_packages", "evilssp", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:winlogon_shell_property", "explorer.exe", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:print_monitor_dll", "localspl.dll", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:print_monitor_dll", "C:\\ProgramData\\mon.dll", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:netsh_helper_dll", "ifmon.dll", "")).is_some());
        // the modules IIS installs are stock where it installs them; the same name elsewhere, or another name, is not
        assert!(stock_reason(&row("windows:persistence:iis_module", "%windir%\\System32\\inetsrv\\cachuri.dll", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:iis_module", "%windir%\\Microsoft.NET\\Framework64\\v4.0.30319\\webengine4.dll", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:iis_module", "C:\\ProgramData\\iis\\cachuri.dll", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:iis_module", "C:\\ProgramData\\iis\\cache64.dll", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:iis_module", "System.Web.Security.FormsAuthenticationModule", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:iis_module", "Contoso.Web.Hooks.RequestTap, Contoso.Web.Hooks", "")).is_none());
        assert!(stock_reason(&row("windows:persistence:netsh_helper_dll", "C:\\Users\\Public\\h.dll", "")).is_none());
    }

    #[test]
    fn linux_stock() {
        assert!(stock_reason(&row("linux:cron:system_job", "System Cron: cd / && run-parts --report /etc/cron.hourly (File: /etc/crontab)", "crond")).is_some());
        assert!(stock_reason(&row("linux:cron:periodic:daily", "Periodic Cron Script: /etc/cron.daily/apt-compat", "crond")).is_some());
        assert!(stock_reason(&row("linux:cron:periodic:daily", "Periodic Cron Script: /etc/cron.daily/backdoor", "crond")).is_none());
        assert!(stock_reason(&row("linux:systemd:service", "Systemd Unit: ssh.service (Desc: x, Exec: /usr/sbin/sshd -D)", "/lib/systemd/system/ssh.service")).is_some());
        assert!(stock_reason(&row("linux:systemd:service", "Systemd Unit: ssh.service (Desc: x, Exec: /usr/sbin/sshd -D)", "/etc/systemd/system/ssh.service")).is_none());
        assert!(stock_reason(&row("linux:systemd:service", "Systemd Unit: x.service (Desc: x, Exec: /opt/x)", "/lib/systemd/system/x.service")).is_none());
        assert!(stock_reason(&row("linux:sudoers:nopasswd", "Sudoers [/etc/sudoers.d/google line 1]: %google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL", "")).is_some());
        assert!(stock_reason(&row("linux:sudoers:nopasswd", "Sudoers [/etc/sudoers line 1]: bob ALL=(ALL) NOPASSWD:ALL", "")).is_none());
        assert!(stock_reason(&row("linux:sudoers:defaults_override", "Sudoers Defaults [/etc/sudoers line 1]: Defaults env_reset", "")).is_some());
        assert!(stock_reason(&row("linux:apt:package_hook", "APT Hook [/etc/apt/apt.conf.d/20listchanges line 1]: DPkg::Post-Invoke { \"/usr/bin/apt-listchanges --apt\"; };", "")).is_some());
        assert!(stock_reason(&row("linux:kernel:module_load", "Kernel Auto-load Module: br_netfilter (File: /etc/modules-load.d/k8s.conf)", "")).is_some());
        assert!(stock_reason(&row("linux:kernel:module_load", "Kernel Auto-load Module: diamorphine (File: /etc/modules)", "")).is_none());
        assert!(stock_reason(&row("linux:shell:profile_d", "/etc/profile.d/bash_completion.sh [line 3]: . /usr/share/bash-completion/bash_completion", "")).is_some());
    }

    #[test]
    fn known_good_csv_roundtrip() {
        let dir = std::env::temp_dir().join(format!("faramir_kg_{}_{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("clean.csv");
        std::fs::write(
            &p,
            "\"timestamp\",\"computer\",\"artifact\",\"event_id\",\"pid\",\"subject_username\",\"target_username\",\"processname\",\"commandline\",\"parentprocessname\"\n\
             \"2026-01-01 00:00:00.000\",\"CLEAN\",\"windows:persistence:registry_run_key\",0,0,\"User\",\"User\",\"agent.exe\",\"C:\\Users\\alice\\AppData\\Roaming\\Corp\\agent.exe\",\"HKCU\\...\\Run\"\n\
             bad row\n",
        )
        .unwrap();
        let (kg, errs) = KnownGood::load(&[&p]);
        assert_eq!(kg.files, 1);
        assert!(kg.rows >= 1);
        assert!(errs.iter().any(|e| e.error_number() == 7005));
        // the same entry on another host for another user matches
        let r = row("windows:persistence:registry_run_key", "C:\\Users\\bob\\AppData\\Roaming\\Corp\\agent.exe", "");
        assert!(kg.contains(&r));
        let r = row("windows:persistence:registry_run_key", "C:\\Users\\bob\\AppData\\Roaming\\Corp\\other.exe", "");
        assert!(!kg.contains(&r));
        let (kg2, errs2) = KnownGood::load(&[dir.join("missing.csv")]);
        assert!(kg2.is_empty());
        assert!(errs2.iter().any(|e| e.error_number() == 7003));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn the_folder_vouches_for_a_name_windows_ships() {
        assert!(windows_ships("svchost.exe") && windows_ships("SvcHost.EXE") && windows_ships("netprofm.dll") && windows_ships("failover.exe"));
        assert!(!windows_ships("coreupdater.exe") && !windows_ships("vmtoolsio.exe") && !windows_ships("tasksche.exe") && !windows_ships(""));
        // (the list is the listings' names and nothing else)
        let names = include_str!("clean/windows_names.txt");
        assert!(names.lines().count() > 12_000);
        assert!(names.lines().all(|l| l == l.trim() && l == l.to_lowercase() && SHIPPED_KINDS.iter().any(|k| l.ends_with(k))));
        assert!(names.lines().zip(names.lines().skip(1)).all(|(a, b)| a < b), "sorted, none twice");
        let service = |cmd: &str| stock_reason(&row("windows:persistence:windows_service", cmd, ""));
        assert_eq!(service(r"C:\Windows\System32\spoolsv.exe"), Some(STOCK_FOLDER));
        assert_eq!(service(r"C:\Windows\System32\coreupdater.exe"), None, "the service of the attacker of The Stolen Szechuan Sauce");
        assert_eq!(service(r"C:\Windows\vmtoolsIO.exe"), None);
        assert_eq!(stock_reason(&row("windows:persistence:netsh_helper_dll", "evil.dll", "")), None);
        assert!(stock_reason(&row("windows:persistence:netsh_helper_dll", "netprofm.dll", "")).is_some());
        assert!(stock_reason(&row("windows:persistence:service_failure_command", r#""C:\Windows\System32\Spectrum.exe" -safemode"#, "")).is_some());
    }

    #[test]
    fn per_user_services_and_package_leftovers() {
        for name in ["CDPUserSvc_8620f6", "PimIndexMaintenanceSvc_3f2a1", "cbdhsvc_12ab"] {
            assert!(per_user_service_name(name), "{name}");
        }
        for name in ["CDPUserSvc", "CDPUserSvc_", "CDPUserSvc_zzzz", "EvilSvc_8620f6", "CDPUserSvc_8620f6_x", "cbdhsvc_123456789"] {
            assert!(!per_user_service_name(name), "{name}");
        }
        let key = |name: &str| row("windows:persistence:deleted:windows_service", name, &format!(r"system:deleted key ControlSet001\Services\{name}"));
        assert_eq!(stock_reason(&key("WpnUserService_8620f6")), Some(PER_USER_SERVICE));
        assert_ne!(stock_reason(&key("pmhrio")), Some(PER_USER_SERVICE));
        let file = |text: &str| row("linux:deleted:file", text, "ext4 journal");
        for left in [
            "/etc/cron.daily/mdadm.dpkg-new (0 bytes, content not recovered) [deleted, directory slack]",
            "/etc/init.d/urandom.dpkg-tmp (10 bytes) [deleted, journal seq 3]",
            "/etc/apt/apt.conf.d/50unattended-upgrades.ucftmp (0 bytes, content not recovered) [deleted, directory slack]",
            "/etc/apt/apt.conf.d/sedEyNCLi (0 bytes, content not recovered) [deleted, directory slack]",
            "/etc/pam.d/common-session.pam-new (1470 bytes, content blocks reused) [deleted, journal seq 36260]",
            "/lib/systemd/system/reboot.service (1068 bytes, content blocks reused) [previous version written 2016-03-29 17:32:18.000, journal seq 32087 (replaced by rename)]",
            "/lib/systemd/system/default.target (0 bytes, content not recovered) [previous version written 1970-01-01 00:00:00.000, directory slack]",
            "/lib/systemd/system/org.freedesktop.locale1.busname (2361856 bytes, content blocks reused) [deleted, journal seq 32087]",
        ] {
            assert_eq!(stock_reason(&file(left)), Some(PACKAGE_LEFTOVER), "{left}");
        }
        for kept in [
            "/etc/systemd/system/.cluster.service.swp (12288 bytes) [deleted 2019-10-06 22:28:35.000, journal seq 31765]",
            "/etc/passwd (1421 bytes) [previous version written 2019-10-05 11:06:38.000, journal seq 36137 (replaced by rename)]",
            "/etc/cron.d/sedative (10 bytes) [deleted, journal seq 3]",
            "/lib/systemd/system/evil.service (300 bytes) [deleted 2019-10-06 22:28:35.000, journal seq 31765]",
        ] {
            assert_ne!(stock_reason(&file(kept)), Some(PACKAGE_LEFTOVER), "{kept}");
        }
    }
}
