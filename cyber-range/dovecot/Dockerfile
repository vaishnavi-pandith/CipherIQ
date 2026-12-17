FROM alpine:3.20

RUN apk add --no-cache dovecot openssl

COPY dovecot.conf /etc/dovecot/dovecot.conf

RUN addgroup -g 2000 mailstore && \
    adduser -D -u 2000 -G mailstore -H mailstore && \
    mkdir -p /etc/dovecot/certs /var/mail/alice/new /var/mail/alice/cur /var/mail/alice/tmp \
      /var/mail/bob/new /var/mail/bob/cur /var/mail/bob/tmp && \
    chown -R 2000:2000 /var/mail && \
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /etc/dovecot/certs/dovecot.key \
      -out /etc/dovecot/certs/dovecot.pem \
      -days 30 -subj "/CN=imap.cipheriq.test/O=CipherIQ Lab" && \
    printf "alice:{PLAIN}lab-alice-pass:2000:2000::/var/mail/alice::\nbob:{PLAIN}lab-bob-pass:2000:2000::/var/mail/bob::\n" > /etc/dovecot/users

EXPOSE 143 993

CMD ["sh", "-c", "mkdir -p /var/mail/alice/new /var/mail/alice/cur /var/mail/alice/tmp /var/mail/bob/new /var/mail/bob/cur /var/mail/bob/tmp && chown -R 2000:2000 /var/mail && exec dovecot -F"]
