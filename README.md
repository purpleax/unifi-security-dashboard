# UniFi security dashboard

A self-hosted dashboard showing what the devices on a UniFi network connect to, and what the gateway blocks. Built for a Cloud Gateway Fiber running UniFi Network 11.1.

- **Live map:** a globe of connections from your devices to outside addresses, a few seconds behind real time
- **Connections:** device-to-destination map by site, DNS name, IP address, network owner, country or app, plus first-time destinations
- **DNS:** which DNS service each device uses, with an alert when one bypasses the service set on your gateway
- **Check-ins:** devices that contact the same place at steady intervals, with an alert when a new one starts
- **Devices:** a profile of what each device normally does and what it did today, and an alert when one you choose is away too long
- **Uploads:** which devices send the most data, where to, and the largest single uploads
- **Behaviour:** days when a device broke its own pattern, such as a new country, a new port or a large upload, each with its reasons
- **Security:** connections let in from the internet and what could be letting them in, blocked traffic, intrusion prevention matches, scans from outside, and alerts for new devices and internet drops
- **Log:** a searchable history, kept for a year by default

It only reads from the gateway and never changes a setting.

What's planned, and in what order, is in the [roadmap](ROADMAP.md).

## Run it

You need an API key from the gateway: **Network → Settings → Control Plane → Integrations**.

```bash
cp .env.example .env   # then fill it in
docker compose up -d --build
```

Open `http://<docker host>:8080` and enter any user name with your `DASHBOARD_PASSWORD`. The page is plain HTTP, so keep it on a trusted network or put it behind an HTTPS reverse proxy. Don't expose it to the internet.

## Good to know

- Flow, history and event data come from UniFi's undocumented API, so a gateway update could break them. The dashboard says which source stopped working. `npm run probe` checks each one and saves only field names, counts and fixed labels.
- The gateway reports a connection once it ends, so long ones appear late.
- Blocked threats raise one alert per device and rule, with a running count. Once dismissed, it comes back only if it becomes high risk or is still happening a week later. A threat that was allowed through always gets its own alert.
- Behaviour alerts are off until you turn them on from the Behaviour page. Each device needs 14 full days of history first, and upload limits need 7. A day counts only if the dashboard was running for most of it, because the gateway thins out allowed connections after about a day.
- Behaviour rules use whole days in the `TZ` time zone, so set it to yours.
- The gateway logs connections it lets in against its own public address, not the device they reach. The dashboard works out the likely device from who else talks to the same address, and marks it "likely". It can show that UPnP is on, but not which ports devices have opened with it.
- A device that connects directly to ten or more unnamed addresses on five or more networks within a day gets one alert, as file sharing and some streaming apps do this, and so does some malware. Mark it as expected if you know the app. The gateway doesn't record DNS lookups, so the dashboard can't tell for certain that a connection was made without one.
- Offline alerts are only for the devices you choose. The Devices page suggests cameras, storage, hubs and smoke alarms, each with a time limit based on how long it is usually away. The gateway is asked once a minute, so shorter gaps can be missed, and it may take a few minutes to notice that a device has gone. Each device has one alert, which changes to "Back online" when it returns. The server running this dashboard can't report itself missing.
- A scan alert means one of your devices tried five or more addresses on a port attackers look for (such as Telnet, SSH or Windows file sharing), five or more private addresses on any one port, or ten or more ports on one address, within an hour. Only TCP counts. Traffic between two devices on the same network doesn't pass through the gateway, so a scan that stays inside one network can't be seen.
- Check-ins are common and mostly harmless: hubs, cameras and phones all do it. The dashboard watches for a week first and lists what it finds without alerting. After that, a new one raises one alert. One to an address on Spamhaus DROP or HaGeZi's list always does. It allows for timing that varies by up to 30%. A check-in needs ten contacts over at least two hours to show, so one that happens less than twice a day won't.
- DNS over HTTPS can only be spotted for well-known services, because it looks like ordinary web traffic.
- Network owners come from a list the dashboard downloads once a week from [IPtoASN](https://iptoasn.com). Addresses are looked up on your own server and never sent out. It names who runs the network, which may be a hosting company and not the service itself. Set `NETWORK_OWNERS=off` to stop the download.
- Threat lists are downloaded once a day, about 5 MB, and searched on your own server: [Spamhaus DROP](https://www.spamhaus.org/drop/) (criminal and hijacked networks), [HaGeZi's threat list](https://gitlab.com/hagezi/mirror) (malicious names) and [IPsum](https://github.com/stamparm/ipsum) (addresses on three or more public lists). The first two raise one alert per device and list when a device gets through to something on them. IPsum only adds a label. Each list belongs to its author and is not part of this repository. A clean result doesn't prove a connection is safe. Set `THREAT_LISTS=off` to stop the downloads.
- It gives a country for each address, not a city.
- Many connections have no DNS name. Names marked "likely" come from another connection to the same address.
- Traffic between devices on the same network usually stays on the switch, out of the gateway's sight.
- The gateway's certificate is remembered on first use. If it changes, collection stops until you delete `gateway-cert` from the data volume.

## Develop

Needs Node 24 or later.

```bash
npm install
npm run build && npm start   # http://127.0.0.1:8080
npm test && npm run typecheck
```

`npm run dev` serves the pages with live reload while `npm start` runs.

Country positions come from [world-countries](https://github.com/mledoze/countries) (ODbL) and map outlines from [world-atlas](https://github.com/topojson/world-atlas) (Natural Earth).
