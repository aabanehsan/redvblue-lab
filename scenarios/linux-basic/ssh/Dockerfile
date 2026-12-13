FROM alpine:3.20
RUN apk add --no-cache openssh \
 && adduser -D -s /bin/sh student \
 && echo 'student:student' | chpasswd \
 && ssh-keygen -A \
 && printf 'PasswordAuthentication yes\nPermitRootLogin no\n' >> /etc/ssh/sshd_config \
 && echo 'RVB{ssh-weak-password}' > /home/student/flag.txt \
 && chown student:student /home/student/flag.txt
# Weak on purpose: a guessable password for a normal user. Lab credential only.
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
