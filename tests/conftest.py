import os, sys, tempfile

_tmp = tempfile.mkdtemp(prefix="sna-test-")
os.environ.update(SNA_DATA=os.path.join(_tmp, "data"), SNA_LOG=os.path.join(_tmp, "app.jsonl"), SNA_BCRYPT_COST="4",
                  SNA_JWT_TTL="2", SNA_RL_RPS="1000", SNA_RL_BURST="1000", SNA_LOGIN_MAX_FAILS="5", SNA_LOGIN_LOCK="2",
                  SNA_QUIET="1")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
