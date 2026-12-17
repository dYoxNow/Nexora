# Nexora Portable · Operator guide

> This document describes the archived 1.x release. See the [2.0 offline guide](INSTRUKCJA_PL.md) for the current interface.

**Windows x64 · 1.0.0-rc.1**

This is a release candidate under evaluation. Production approval is blocked. Tests on clean Windows 10 and 11 installations, a second device and isolated live integrations still require separate environments. The Polish [acceptance matrix](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/RELEASE_CHECKLIST.md) and [limitations](../KNOWN_LIMITATIONS.md) describe the evidence and gaps. Start with the training project.

## First launch

1. Extract the ZIP to a separate local folder. Check the SHA-256 digest of `Nexora.exe` against the value supplied through a trusted channel. Run `Get-FileHash -Algorithm SHA256 -LiteralPath .\Nexora.exe` in PowerShell in that folder. This candidate is unsigned. Stop if the digest differs or organisational policy blocks execution. Check the source of the file before proceeding.
2. Run `Nexora.exe` as a standard user. The desktop uses Direct3D 12. It does not need an installer, Office, a browser, a scanner, a cloud account or an additional capture driver. The portable program keeps local settings, project history and recovery data on the computer. Treat these locations as part of the workstation's data boundary.
3. Select **PL** on the project screen to switch to English. In **Settings → Appearance**, select the theme, scale, reduced motion and lock interval. **Help** and **Licensing and version** are available under Settings. You can search the component list and export the complete notices as a ZIP file.
4. Choose **Open sample**. This creates a separate training copy of a 5 MW solar site with five stations, 82 assets and three snapshots. Check the **DEMO** badge. Values supplied by an operator or imported from a source retain their original language. A training audit uses sample observations. To explore all 18 document types, open a copy of `DEMO/DEMO-PV-05.nexora` from the ZIP. Keep the original unchanged to preserve its checksum.
5. In **Map**, select a snapshot, compare **Physical** with **L3** and open the table. In **Inventory**, filter by **No IP** and inspect a device. In **Audits**, review a finding and its evidence. In **Reports**, open a document, expand a section, use the print preview and select **Export report → PDF**. Reopen the project and check the same revision.

## Set up a site

Select **New project**, enter the project name, site and document author, and choose **Create project**. For confidential material, select **Encrypt project and recovery copies** before the first save. Use a unique passphrase of at least 15 characters and at most 1024 UTF-8 bytes. Keep it separately. There is no master password or recovery key. Earlier unencrypted copies remain readable after creating an encrypted copy.

Use **Open project** for an existing file or **Import documentation** for supplied data. Switch sites using the top bar. Check the path, save time and source status on each visit. The default destination uses the current Windows Downloads known folder, including system redirection, under `Dokumentacja_OT`. A project has a distinct folder with a short ID. `Projekt` contains working files, `Kopie` holds recovery versions, `Audyty` holds audits and `Raporty` holds reports. A synced Downloads folder can disclose data to another service. Choose an approved local folder in **Settings → Global storage** or **Project**.

## Choose a measurement scope

1. On the dashboard, open **Windows interfaces** next to **Start audit**. Check link state, active addresses, prefixes, gateways and the counter of selected adapters. Review the initial Ethernet suggestion. Select only authorised adapters, including Wi-Fi when needed. A list filter can hide selected rows. Select **Apply selection**. No selection disables Start.
2. For an existing L2TP/IPsec, SSTP, OpenVPN, FortiClient SSL VPN or IPsec tunnel, use **Active VPNs** and check **VPN type**. A driver hint may be ambiguous. Confirm the type from your connection documentation. Nexora does not create connections or need VPN credentials.
3. If one physical adapter carries several types of traffic, choose **Shared adapter**. Local counters then represent the carrier as a whole. A shared carrier cannot confirm a tunnel-specific HTTPS result. With a dedicated adapter, leave the VPN network number at 0 to isolate observations. Reuse an explicit number from 1 to 9999 only for verified observations of the same network. Confirm the number before each audit. Separate sites can have identical prefixes.
4. Select a profile and use **Apply profile**. **Quick** covers inventory, services, map and summary. **Full** adds policy, configuration, risk and documentation checks. **Acceptance** helps prepare handover evidence and signatures. **OT** emphasises production impact and responsibility. **Custom** lets you set the scope of reports. Check the sampling interval, typically 60 seconds or 120 seconds for OT.
5. Choose **Start audit**. The selected scope is frozen. A newly connected interface stays outside it. Loss of a selected source can make the result incomplete. **Run in background** keeps the window available. **Finish sampling** ends the current window early. Cancellation stops further stages where possible. Review the partial snapshot and completed reports. A resumed measurement starts a new window. Missing documents can be completed using the recorded snapshot.
6. Choose **View results**, **Review gaps** or **Open report**. Check the time of each observation against the snapshot cutoff. Include later evidence in a new revision. Repeat only within the approved scope.

## Interpret the results

**Network health** shows per-adapter counters, trends, sample quality and tables. In **Audits → Network health → VPN routes**, enter a known IPv4 or IPv6 destination to compare saved prefixes and metrics. The lookup is local. It does not query DNS or contact that address. Inspect ties, routing compartments, lost sources and shared carriers. A local listener does not prove that the service is reachable remotely. A neighbour cache may contain stale entries. Missing packets may reflect the observation point or a short interval.

**Internet**, **Router security** and **Evidence coverage** have separate meanings. Check the adapter, zone, IP family and the equipment to which the conclusion applies. A default route cannot establish end-to-end availability. **Integrations → Internet** is off by default. The optional Cloudflare profile uses `one.one.one.one` for the TLS and HTTP hostname and a fixed destination such as `1.1.1.1`. A successful response applies only to that target, interface and time. Only enable an online check with explicit authorisation. Leave it disabled during passive work. Optional packet observation is also restricted to suitable environments. Counter sampling and offline capture import remain available independently.

## Add documentation

- In **Sources**, import one or several files. Confirm the project, observation domain, source type, worksheet and column mapping. Check the preview and skipped records before merging. For PCAPNG, confirm the section and interface. The application stores derived metadata. Retain the source separately only when policy permits.
- The Nmap indicator separates local program metadata, XML import readiness and the latest report. Open XML files, drop them into the import workflow or select a watched folder. Review source history and quarantine. Completed hosts may be available from an interrupted report. Preserve reported states such as filtered or open|filtered. A missing row does not establish a closed port. The program does not launch a scanner.
- Attach existing PDFs, photographs and documents as evidence with descriptions and access restrictions. Remove secrets and personal data before import. Review EXIF and other embedded metadata. A restricted attachment requires the project passphrase again. An exported unencrypted copy is independent of the protected project. A PDF alone cannot restore the database.
- For signed data updates, use **Integrations → Offline packages**. Verify the publisher’s public key fingerprint independently, inspect the preview and check the version. A `.nexora-pack` contains application data updates. It is separate from site documentation.

## Maintain the register and the map

Select the correct register in **Inventory**. Use **Filters**, **Columns** and **Views** to arrange it. Choose **Add asset**, enter a name, role and domain, set custom fields and choose **Save entry**. Assets without IP addresses can still have an owner, evidence and stable UUID. Keep design values separate from observations and approvals. Check the affected selection before a bulk edit. Review the revision, author and change history.

The map supports physical, L2, L3, VLAN, zone, WAN/VPN, traffic, serial and design views. Use grouping and the overview for large sites. Open the internal relationships of a group for detail. Pan with the middle mouse button, zoom, filter and pin manual positions as needed. The table provides an alternative to the graph. Use SVG, PNG, PDF, GraphML or draw.io XML to exchange the relevant view.

Inspect the evidence, time and ports for a link. LLDP can describe protocol adjacency. Forwarding tables show reachability. A blocked STP port can still be connected. A physical cable needs independent confirmation. For an unknown segment, record the labels at both ends, a dated field decision and an appropriate photograph. Do not assign a gateway's MAC address to a remote host.

## Decisions and reports

Filter findings by status, group and scope. PASS means the individual test has supporting evidence. FAIL needs action. PARTIAL and UNKNOWN indicate missing coverage or knowledge. MANUAL_REVIEW requires a reviewer. NOT_APPLICABLE needs a reason. Check the denominator and coverage before using a score. Review the risk criteria, owner, due date and checklist evidence. Track corrective work in Tasks, Kanban and the calendar. Compare comparable snapshots under Changes. Missing data in a partial sample does not prove removal.

Maintain the entity, service, system and site records separately. Confirm public address ranges and domains with the responsible administrator. Legal applicability, organisational controls and approval require evidence outside the application. The Polish KSC material is an aid to documentation. It cannot certify compliance or submit a filing.

In **Reports**, filter by site, date, type, author, revision or status. Set **Organisation** details and a logo where appropriate. Select **New report**, choose a type, review required and optional sections, A4 orientation and A3 map sheets. Check the print preview before approval. Keep the approved edition and create a new revision for later changes. Use **Export report** for the original PDF. A Windows printer may add an author or other driver metadata. For an investor, inspect the restricted report, including free text and branding, before release.

| Purpose | Format and checks |
|---|---|
| Full project | `.nexora` preserves the editable model and original documents. Transfer a verified export or a closed project. |
| Selected scope | `.nexora-part` includes a manifest and dependencies. Check counts, conflicts, sensitivity and destination. |
| Editable table | Use XLSX or CSV with the original UUID, revision and schema columns. Import identifiers as text to preserve leading zeroes. Excel PL uses UTF-8 BOM and semicolons. Universal uses UTF-8 and commas. |
| Document | PDF, offline HTML, XLSX, JSON or CSV. These files can disclose plaintext outside the project. |

For a merge, review new, unchanged, conflicting and rejected rows. Keep local data, accept the incoming version or preserve a separate revision as appropriate. Check the result after reopening. Confirm links, UUIDs, evidence, approval and PDF revisions. On another computer choose local folders, interfaces and permissions again.

## Recovery and shortcuts

Auto-save normally commits after four seconds of inactivity and schedules a write within 30 seconds of continuous editing. A running write must finish first. Check the bottom status bar. A fallback copy is separate from a successful save to the intended path. If access fails, leave the project open, read the recovery location and retry after clearing the conflict or selecting another folder. Emergency files may remain under `LocalAppData\Nexora\Odzyskiwanie`. After a crash, keep the project and any matching `-journal` together. Reopen the project, verify the last committed revision and save the recovered copy. Avoid concurrent editors on shared storage.

Use **Ctrl+N** and **Ctrl+O** to create and open projects. **Ctrl+S** saves, **Ctrl+Z** undoes a supported change and **Ctrl+F** searches the current view. **Tab** and **Shift+Tab** move focus. **Enter** confirms the current action and **Esc** returns or closes a dialog. **Ctrl+plus**, **Ctrl+minus** and **Ctrl+0** adjust or reset scale. In print preview, use **Home**, **End** and **Ctrl+P**.

Lock the workstation when leaving it. The application masks passwords and locks its key buffers, but an open project still has data in process memory. Close it before handing over the computer. For support, provide the application version, Windows build, last action and a redacted error message. Exclude site files, unredacted screenshots, credentials and keys.
