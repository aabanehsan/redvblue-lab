FROM nginx:1.27-alpine
# Weak on purpose: directory listing is on and a backup folder is left in the web root.
COPY default.conf /etc/nginx/conf.d/default.conf
COPY site/ /usr/share/nginx/html/
