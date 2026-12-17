FROM alpine:3.20

RUN apk add --no-cache postfix openssl ca-certificates

COPY main.cf /etc/postfix/main.cf

RUN addgroup -g 2000 mailstore && \
    adduser -D -u 2000 -G mailstore -H mailstore && \
    mkdir -p /etc/postfix/certs /var/mail/alice/new /var/mail/alice/cur /var/mail/alice/tmp \
      /var/mail/bob/new /var/mail/bob/cur /var/mail/bob/tmp && \
    chown -R 2000:2000 /var/mail && \
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /etc/postfix/certs/mail.key \
      -out /etc/postfix/certs/mail.pem \
      -days 30 -subj "/CN=mail.cipheriq.test/O=CipherIQ Lab" && \
    printf "alice@cipheriq.test alice/\nbob@cipheriq.test bob/\n" > /etc/postfix/vmailbox && \
    postmap lmdb:/etc/postfix/vmailbox

EXPOSE 25 587

CMD ["sh", "-c", "mkdir -p /var/mail/alice/new /var/mail/alice/cur /var/mail/alice/tmp /var/mail/bob/new /var/mail/bob/cur /var/mail/bob/tmp && chown -R 2000:2000 /var/mail && exec postfix start-fg"]
