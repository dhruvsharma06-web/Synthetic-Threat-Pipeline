FROM alpine/git:2.49.1 AS source
ARG DVWA_REF=2.5
RUN git clone --depth 1 --branch "$DVWA_REF" https://github.com/digininja/DVWA.git /src

FROM php:8.3-apache-bookworm
LABEL description="Docker image for DVWA (Damn Vulnerable Web Application) honeypot"

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpng-dev libjpeg-dev libzip-dev \
    && docker-php-ext-install mysqli gd zip pdo pdo_mysql \
    && rm -rf /var/lib/apt/lists/* \
    && a2enmod rewrite

COPY --from=source --chown=www-data:www-data /src/ /var/www/html/dvwa/
COPY apache-vhost.conf /etc/apache2/sites-available/000-default.conf
COPY log-post-body.php /usr/local/lib/php/log-post-body.php
RUN chmod -R 777 /var/www/html/dvwa/hackable/uploads/

# compose mounts config.inc.php, which points at the separate database container
EXPOSE 80
