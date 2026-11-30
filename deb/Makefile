# Debian source and package names cannot contain '_' (it separates name and
# version in file names), so the deb build uses openpgmst where rpm uses openpgm_st.
# The source name must match Source: in deb/control and the changelog.
debname  := openpgmst
debver   := $(debname)-$(ver_build)

debdate  := $(shell date -R)
debbuild := dpkgbuild/$(debver)
debian   := dpkgbuild/$(debver)/debian
origtgz  := $(debname)_$(version).orig.tar.gz
debtgz   := $(debname)_$(ver_build).debian.tar.gz

.PHONY: debian
debian:
	rm -rf $(debbuild)
	mkdir -p $(debbuild)
	for i in $(srctree) ; do ln -sf ../../$$i $(debbuild) ; done
	( cd dpkgbuild && tar chzf $(origtgz) --exclude=".*.sw*" $(debver) && rm -rf $(debver) )
	mkdir -p $(debian)
	cp -a deb/copyright deb/rules $(debian)
	mkdir -p $(debian)/source
	cp -a deb/source/format $(debian)/source
	sed -e "s/999.999/${ver_build}/" \
	    -e "s/__DATE__/${debdate}/" < deb/changelog > $(debian)/changelog
	sed -e "s/99999/${major_num}.${minor_num}/" < deb/control > $(debian)/control
	( cd dpkgbuild && tar chzf $(debtgz) --exclude=".*.sw*" $(debver) && rm -rf $(debver) )

.PHONY: dist_dpkg
dist_dpkg: debian
	( cd dpkgbuild && tar xzf $(debtgz) && tar xzf $(origtgz) )
	( cd dpkgbuild/$(debver) && debuild -i -us -uc -F )
	rm -rf dpkgbuild/$(debver)
