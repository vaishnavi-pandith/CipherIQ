FROM alpine:3.20

RUN apk add --no-cache dovecot openssl

COPY dovecot.conf /etc/dovecot/dovecot.conf

RUN mkdir -p /etc/dovecot/certs /var/mail && \
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /etc/dovecot/certs/dovecot.key \
      -out /etc/dovecot/certs/dovecot.pem \
      -days 30 -subj "/CN=imap.cipheriq.test/O=CipherIQ Lab" && \
    adduser -D -H alice && adduser -D -H bob && \
    echo "alice:lab-alice-pass" | chpasswd && \
    echo "bob:lab-bob-pass" | chpasswd

EXPOSE 143 993

CMD ["dovecot", "-F"]
