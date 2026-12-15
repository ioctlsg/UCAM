# 1.30 = current stable branch (security-supported; 1.27 is EOL).
# "-slim" drops the njs/image-filter extras from the official image. Note:
# mp4/dav/mail stay compiled-in but are inert unless configured in nginx.conf —
# this config only does static files + proxying. A source-built minimal nginx
# would be the option if you want them physically absent.
FROM nginx:1.30-alpine-slim

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY src /usr/share/nginx/html

EXPOSE 80
