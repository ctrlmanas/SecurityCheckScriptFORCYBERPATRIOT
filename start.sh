#!/bin/bash



getDistro(){
  echo "What version of Linux are you using? ('mint' or 'debian')"
  local distro
  read distro
  #parse some other ways that they might input
  if [ "$distro" = "m" ] || [ "$distro" = "mint21" ] ; then
    distro="mint"
  fi

  if [ "$distro" = "d" ] || [ "$distro" = "deb" ] ; then
    distro="debian"
  fi

  echo "$distro"
}

getAccountInformation(){
  local curDir=$(pwd)
  cat /etc/passwd
}


main(){
  getDistro
}



main