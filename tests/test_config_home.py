from aegis import config


def test_aegis_home_wins_over_the_config_file(tmp_path, monkeypatch):
    conf = tmp_path / "config.toml"
    conf.write_text('data_dir = "' + str(tmp_path / "from-file") + '"\n')
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path / "from-env"))
    assert config.load(str(conf)).data_dir == tmp_path / "from-env"


def test_config_file_is_used_without_aegis_home(tmp_path, monkeypatch):
    conf = tmp_path / "config.toml"
    conf.write_text('data_dir = "' + str(tmp_path / "from-file") + '"\n')
    monkeypatch.delenv("AEGIS_HOME", raising=False)
    assert config.load(str(conf)).data_dir == tmp_path / "from-file"
