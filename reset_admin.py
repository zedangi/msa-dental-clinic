# Put this file next to server.py, then run:  python reset_admin.py
import server
server.init()
server.q("UPDATE users SET password=? WHERE username='admin'", (server.hash_pw("admin123"),))
print("Done. Login at /admin -> username: admin   password: admin123")
