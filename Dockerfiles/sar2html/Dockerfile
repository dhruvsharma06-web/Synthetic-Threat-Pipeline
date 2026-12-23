FROM alpine/git:2.49.1 AS source
# Pinned: 3.2.2 is the last PHP release (and the vulnerable one). Later versions are a Python app.
ARG SAR2HTML_REF=3.2.2
RUN git clone --depth 1 --branch "$SAR2HTML_REF" https://github.com/cemtan/sar2html.git /src

# This old image is Debian 11, whose packages have left the mirrors: do not run apt-get here.
FROM php:7.4-apache
COPY --from=source --chown=www-data:www-data /src/www/ /var/www/html/
COPY apache-vhost.conf /etc/apache2/sites-available/000-default.conf
EXPOSE 80
