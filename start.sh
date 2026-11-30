#!/bin/bash


tempFile=$(mktemp) #to be used everywhere. No threading and files only need to persist for the duration of the local function so might as well only have one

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

getUserAccountInformation(){
  local curDir=$(pwd)
  local line
  local output=$(awk -F':' '{if($3 >= 1000 && $1 != "nobody") print $0}' /etc/passwd)
  while read line; do
    echo $line
  done <<<"$output"
}

#$1 is list of found users in system $2 should be list of approved users
#Exit code "2" means that the user opted out of account validity checking.
checkUserAccountValidity(){
  local line
  if [ "$2" = "" ] ; then
    exit 2
    return [2] #the user didn't want to check for account validity. So we are going to skip it.
  fi
  while read foundUserData ; do
    local username="$(awk -F':' '{print $1}' <<< $foundUserData)"
    local validUser
    local found="false"
    while read validUser; do
      if [ $validUser = $username ]; then
        found="true"
        break
      fi
    done <<< "$2"

    if [ $found = "true" ] ; then
      #don't need to do anything about it because its valid!
      local pass
    else 
      echo "$username is an INVALID user!"
    fi
    
    #if [ echo $2 | grep $username ] ; then
    #  echo $line
    #fi
  done <<< "$1"
  #if [ (awk -F':' '{print $1}' $tempFile) ] ; then

  #fi
}

main(){
  getDistro
  local foundUserAccounts="$(getUserAccountInformation)"
  echo "Enter all valid users seperated by a space. Enter '' to skip valid user check"
  local validUsers
  read validUsers
  checkUserAccountValidity $foundUserAccounts $validUsers
}



main