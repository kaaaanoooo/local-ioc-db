from local_ioc_db.iocdb import normalize_ioc


def test_normalize_ip():
    assert normalize_ioc("8.8.8.8") == ("8.8.8.8", "ip")


def test_normalize_domain():
    assert normalize_ioc("Example.COM") == ("example.com", "domain")


def test_refang_domain():
    assert normalize_ioc("evil[.]example") == ("evil.example", "domain")


def test_refang_url():
    assert normalize_ioc("hxxp[:]//evil[.]example/a.exe") == ("http://evil.example/a.exe", "url")


def test_hash_md5():
    assert normalize_ioc("d41d8cd98f00b204e9800998ecf8427e")[1] == "hash_md5"


def test_hash_sha1():
    assert normalize_ioc("3395856ce81f2b7382dee72602f798b642f14140")[1] == "hash_sha1"


def test_hash_sha256():
    assert normalize_ioc("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")[1] == "hash_sha256"
