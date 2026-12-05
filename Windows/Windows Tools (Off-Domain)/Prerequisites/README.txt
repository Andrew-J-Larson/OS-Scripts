PREREQUISITES
=============

Install-Core-Admin-Tools.bat
  Installs these Windows features:
    - RSAT: Active Directory Domain Services and Lightweight Directory Services Tools
    - RSAT: BitLocker Drive Encryption Administration Utilities
    - RSAT: Active Directory Certificate Services Tools
    - RSAT: DHCP Server Tools
    - RSAT: DNS Server Tools
    - RSAT: File Services Tools
    - RSAT: Group Policy Management Tools
    - RSAT: Server Manager
    - Print Management Console
  Optionally removes any other installed RSAT features (it asks first).

Install-All-RSAT-Tools.bat
  Installs every RSAT feature available.
  Optionally also installs the Print Management Console and the
  Services for NFS administrative tools (it asks first).

Install-Print-Management.bat
  Installs the Print Management Console feature.

Install-NFS-Admin-Tools.bat
  Enables the Services for NFS administrative tools feature
  (NFS-Administration). Does not enable the NFS client.

Installing faster from an ISO (optional, suggested)
  RSAT features and Print Management normally download from Windows Update,
  which can take a long time (often 15-30 minutes per feature). Installing
  from Microsoft's "Languages and Optional Features" ISO is suggested to
  make the install much shorter for some or most of these tools. It isn't
  required: without it, the installers still work from Windows Update.

  To use it, either mount the ISO before running an installer, or put the
  .iso file in this folder (it's mounted and unmounted automatically).
  Anything the ISO can't provide still comes from Windows Update.
  Install-NFS-Admin-Tools.bat doesn't need it.

  For Windows 11 24H2 and 25H2, the ISO is listed on Microsoft Learn under
  "Add languages to a Windows 11 Enterprise image" (Azure Virtual Desktop).
