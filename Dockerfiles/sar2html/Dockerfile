FROM php:7.4-apache

# Pinned: 3.2.2 is the last PHP release (and the vulnerable one). Later versions are a Python app.
ARG SAR2HTML_REF=3.2.2
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 --branch "$SAR2HTML_REF" https://github.com/cemtan/sar2html.git /opt/sar2html \
    && cp -r /opt/sar2html/www/. /var/www/html/ \
    && rm -rf /opt/sar2html \
    && chown -R www-data:www-data /var/www/html

COPY apache-vhost.conf /etc/apache2/sites-available/000-default.conf
EXPOSE 80
