#!/bin/bash
echo "What version of Linux are you using? ('mint' or 'debian')"
read linuxVer
#parse some other ways that they might input
if ["$linuxVer" = "m" || "$linuxVer" = "mint21"] ;
  linuxVer="mint"
fi

if ["$linuxVer" = "d" || "$linuxVer" = "deb"] ;
  linuxVer="debian"
fi

