[← faramir](../README.md)

# Supported evidence

| Input | Handling |
|---|---|
| `.E01` / `.Ex01` | EWF reader, file systems parsed in place. MBR and GPT partitions; every partition is identified by its signature, not its type code. |
| `.dd` `.raw` `.img` `.001` | Raw and split-raw images, whole disks or single volumes. |
| Any other name | A disk image with no extension, or with one that is not an image's (a cloud snapshot such as an Azure OS disk export, `snap-<host>_os_disk-<date>`), is recognised by its content: EWF, VHD, VHDX, QCOW2 and VMDK by their magic, a raw copy by its GPT, its MBR or the file system it starts with. The content also decides the reader: a fixed VHD named `.dd` is read as a VHD, a raw disk named `.vhd` as raw. |
| NTFS volumes | Registry, user hives, tasks and event logs extracted; BitLocker volumes reported and skipped; every Volume Shadow Copy extracted and diffed against the live volume. |
| Linux volumes | ext2/ext3/ext4 and XFS (v4 and v5), as a partition or as a linear LVM logical volume (any VG, any number of LVs, one PV). The persistence surface is copied out as a root tree; usr-merged `/lib` is read once. ext4 volumes also give back deleted and rewritten files through the journal. btrfs, F2FS and LUKS volumes are recognised and reported, not read. |
| `.vmdk` | Monolithic or split, sparse or flat, streamOptimized (compressed). Snapshots, `-flat` and `-sNNN` extents are read through their descriptor. |
| `.vhd` `.vhdx` | Fixed and dynamic. Differencing disks are reported as incomplete. |
| `.qcow2` | The disks of KVM / libvirt, Proxmox, OpenStack and Nutanix AHV: versions 2 and 3, any cluster size, compressed with deflate or zstd. An overlay (what a snapshot leaves) is read together with its backing files when they are in the same folder; without them it is reported as incomplete. Encrypted images and those with an external data file are reported and not read. |
| `.zip` `.tar` `.tar.gz` `.tgz` | Only forensic artifacts are extracted. Nested archives are expanded in place. Encrypted zips are tried with the usual forensic passwords. |
| KAPE, Velociraptor, Cortex XDR, CyLR, UAC | Detected from their markers; the host name comes from the package. A Linux collection (UAC) is named by what the machine answered: its `hostname.txt`, else its `[root]/etc/hostname`; the name of the package only when neither holds a name. So a UAC package and an image of the same machine give one host. |
| Cortex XDR online triage | The zip the console offers for download after a triage: one folder per collector, a table (`.csv`) or the collector's raw files in a zip named after it (`cron_files/cron_files_<id>_<id>.zip`). Recognised by that layout, whatever the download is called. Each raw file is put back at the path its collector's `manifest.json` gives (`entry_1_0/crontab` becomes `/etc/crontab`), so the package is read as the tree of the host: one host per package, named by the `host_name` column of its tables, each finding cited by its real path. A file takes the modification time the triage's own listing (`bodyfile/bodyfile.csv`) has for it; the findings of a file the listing does not name carry no time (the package has none for it, and the moment it was unpacked says nothing about the host). The tables themselves are not read. Tested on Linux packages. |
| Directory | Mounted volume or already-extracted collection, Windows or Linux. |
| Browser profiles | From images and packages: Chromium-family `Preferences`, `Secure Preferences` and extension manifests, Firefox `extensions.json`, enterprise policy files; caches are never copied. Linux: `~/.config/<browser>`, `~/.mozilla/firefox`, snap and flatpak paths, `/etc/*/policies/managed`. |
| Single file | A hive (with its logs beside it), a systemd unit, a crontab, a shell profile. With `--carve`, any other file is scanned for hives (pagefile, hiberfil, memory dump, unallocated-space dump). |

Hives are recognised by name **and** by header, so `bob_NTUSER.DAT`, `HOST-SOFTWARE`, `C_Windows_System32_config_SYSTEM`, `SOFTWARE.hve` or `artifact_0017.bin` all work.
