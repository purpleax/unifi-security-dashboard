# Roadmap

Each stage builds on the one before, and is finished before the next starts. Every feature stays read-only: nothing here changes a gateway setting. The aim is live and historical analysis and security insights, so alerts are kept to things that need no tuning.

## Done

- Connections let in from the internet, and what allows them
- What each device normally does, and the days that differ
- Devices that bypass your DNS
- Uploads: which devices send the most, and where
- Marking behaviour as expected
- One alert per blocked threat, with a running count

## 1. Know who is on the other end

Later stages need to tell a known service from an unknown address.

- [x] Show the right country on the Connections page when a site uses several
- [x] Network owner for each outside address
- [x] Match outside addresses against public lists of known malicious ones

## 2. Spot suspicious patterns

- [x] Regular check-ins to the same address (beaconing)
- [x] One device trying many others on the network (scanning)
- [ ] Risky ports and unencrypted protocols (set aside for now)
- [x] Devices swapping data directly with many unnamed addresses (peer-to-peer). The gateway doesn't record DNS lookups, so a general "no DNS lookup" alert would mostly be false alarms
- [x] Country watchlist: covered by the gateway's own Region Blocking, which stops the traffic instead of only reporting it

## 3. Watch the home

- [x] A record of when each device left the network and returned

Considered and left out:

- Alerts when a chosen device goes offline: each one would need its own time limit
- Alerts for smart devices contacting new companies: they would need regular tuning. This dashboard is mainly for live and historical analysis and security insights
- Quiet hours: most smart devices are active around the clock, and the Behaviour page already learns each device's usual hours
- Map of which devices talk to each other: traffic inside one network doesn't pass through the gateway, so there is nothing to draw. Worth another look if smart devices are moved to a network of their own

## 4. Bring it together

- [x] Attack trends over time
- [x] Incident timeline: everything around one event, in order
- [ ] Weekly summary

Left out: a risk score for each device, because it would need regular tuning.

## 5. Claude analysis (optional)

Comes last because it is only as good as what the earlier stages find. It needs an API key and sends some network activity outside the home, so it stays off without one.

- [ ] Explain an alert when asked, with device names, MAC addresses and home IP addresses removed first
- [ ] Daily summary in plain English
- [ ] Ask questions about the history

Claude would only explain. It would not raise or dismiss alerts, or mark anything as expected.
