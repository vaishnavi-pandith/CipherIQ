FROM alpine:3.20

RUN apk add --no-cache postfix openssl ca-certificates

COPY main.cf /etc/postfix/main.cf

RUN mkdir -p /etc/postfix/certs && \
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /etc/postfix/certs/mail.key \
      -out /etc/postfix/certs/mail.pem \
      -days 30 -subj "/CN=mail.cipheriq.test/O=CipherIQ Lab"

EXPOSE 25 587

CMD ["postfix", "start-fg"]
