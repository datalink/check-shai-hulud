# check shai-hulud

Checks node_modules against the wiz database.

Install deps

```
npm i
```

Download the latest list

```
curl -o shai-hulud-2-packages.csv \
  https://raw.githubusercontent.com/wiz-sec-public/wiz-research-iocs/refs/heads/main/reports/shai-hulud-2-packages.csv
```

Run 

```
node index.mjs ../crisisworks-app ./shai-hulud-2-packages.csv
```
