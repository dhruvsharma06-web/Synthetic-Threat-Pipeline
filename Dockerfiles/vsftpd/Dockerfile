FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends vsftpd \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/run/vsftpd/empty /var/log/vsftpd \
    && printf '%s\n' /usr/sbin/nologin >> /etc/shells \
    && for account in ftpuser:ftpuser123 alice:alice2024 bob:bob-files admin:admin uploader:changeme; do \
        name="${account%%:*}"; \
        useradd -m -s /usr/sbin/nologin "$name" || exit 1; \
        printf '%s\n' "$account" | chpasswd || exit 1; \
        for file in readme.txt report.txt notes.txt; do \
            printf 'Sample FTP document: %s\n' "$file" > "/home/$name/$file" || exit 1; \
            chown "$name:$name" "/home/$name/$file" || exit 1; \
        done; \
    done

# A failed login waits 2-3 s by default, which would hide the speed of a brute force.
RUN sed -i '/pam_unix.so/s/$/ nodelay/' /etc/pam.d/common-auth
COPY vsftpd.conf /etc/vsftpd.conf
EXPOSE 21 40000-40005
CMD ["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
