# Express demo fork

Demo only. Do not run `npm install` in this folder.

`express@5.3.0` depends on `debug@^4.4.0`. This fixture pins the exact compromised release `debug@4.4.2` (`MAL-2025-46974`, `GHSA-4x49-vf9v-38px`) from the September 2025 npm supply-chain compromise. `accepts` and `cookie` are ordinary Express dependencies and are not the incident. The clean pins are `debug@4.4.1` and `debug@4.4.3`. Vuln Agent pins to `4.4.1`.
