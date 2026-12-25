ARG BASE_IMAGE=mcr.microsoft.com/playwright@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579
FROM ${BASE_IMAGE}
WORKDIR /opt/app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
 && rm -rf /usr/lib/node_modules/npm /usr/bin/npm /usr/bin/npx /root/.npm
# npm installs the dependencies above and is never run again: it is removed, with its own bundled packages (tar,
# undici, brace-expansion), which image scanners report. The OS packages with a published security fix the base
# image does not have yet are upgraded in place (only these; the base stays pinned by digest). Remove a name here once
# the base image ships the fix.
# Chromium does not need Playwright's WebKit media plugins. Remove the unused H.265 parser (CVE-2025-3887).
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
      dbus=1.14.10-4ubuntu4.2 dbus-bin=1.14.10-4ubuntu4.2 dbus-daemon=1.14.10-4ubuntu4.2 \
      dbus-session-bus-common=1.14.10-4ubuntu4.2 dbus-system-bus-common=1.14.10-4ubuntu4.2 \
      dbus-user-session=1.14.10-4ubuntu4.2 libdbus-1-3=1.14.10-4ubuntu4.2 \
      login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4 \
      libc6=2.39-0ubuntu8.14 libc-bin=2.39-0ubuntu8.14 \
 && apt-get purge -y gstreamer1.0-plugins-bad libgstreamer-plugins-bad1.0-0 \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY sandbox/render.cjs /opt/app/render.cjs
USER pwuser
ENTRYPOINT ["node", "/opt/app/render.cjs"]
