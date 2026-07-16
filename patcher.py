# Copyright (c) 2026 idkwh
# 
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

from __future__ import print_function
import os
import requests
from Crypto.Cipher import AES
import libWiiPy
import libTWLPy
import shutil
import zipfile as zip
import time
import sys
import ips
import colorama
from tkinter import filedialog
import stat
from hashlib import md5,sha256
import subprocess
from pathlib import Path

REGIONMAP       = {"EUR":"Europe","USA":"USA","JPN":"Japan","KOR":"Korea"}
CONSOLEMAP      = {"RVL":"Wii","TWL":"DSi"}
RVL_COMMON_KEY  = libWiiPy.title.get_common_key(0)
RVL_KOREAN_KEY  = libWiiPy.title.get_common_key(1)
CMPT_KEY        = libWiiPy.title.get_common_key(2)
TWL_COMMON_KEY  = libTWLPy.get_common_key(0)
REMOTE_CONFIG   = {}
ASSET_BASE      = "https://img.idkwh.ct8.pl/patcher"
# magic
U8_MAGIC        = 0x55AA382D #U8
LZ10_DOL        = 0x11004C43
DCMPR_DOL       = 0x00000100
IPS_MAGIC       = 0x5041544348 #PATCH

DEPENDENCIES    = {}

VERSION         = "1.0"
FORE            = colorama.Fore
BACK            = colorama.Back

if getattr(sys,"frozen",False):
    DIR         = Path(sys.executable).parent
else:
    DIR         = Path(__file__).resolve().parent
TEMPDIR         = DIR/"temp"
PATCHDIR        = DIR/"patched"

def bytereplace(file,old,new):
    with open(file,"rb") as f:
        data = f.read()
    data = data.replace(old,new)
    with open(file,"wb") as f:
        f.write(data)
def byteseek(file,offset,size):
    file = TEMPDIR/file
    with open(file,"rb") as f:
        f.seek(offset)
        return f.read(size)
def textfind(file,text,encoding="utf-8"):
    with open(file,"r",encoding=encoding) as f:
        return text in f.read()
def textreplace(file,old,new,encoding="utf-8"):
    print(f"Replacing text ({old}->{new} with encoding {encoding})...")
    finalfilepath = TEMPDIR/file
    with open(finalfilepath,"r",encoding=encoding) as f:
        data = f.read()
    data = data.replace(old,new)
    with open(finalfilepath,"w",encoding=encoding) as g:
        g.write(data)
def decompressDOL(path,output="00000001",isDOL=True):
    if isDOL: print("Decompressing DOL...")
    else: print(f"Decompressing {path}...")
    LZX = TEMPDIR/"LZX.exe"
    path = TEMPDIR/path
    output = TEMPDIR/output
    cmd = [LZX,"-d",path,output]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def compressDOL(path,method="LZ11",isDOL=True):
    if isDOL: print(f"Compressing DOL using {method}...")
    else: print(f"Compressing {path} using {method}...")
    cmd = "evb"
    LZX = TEMPDIR/"LZX.exe"
    path = TEMPDIR/path
    if method == "LZ11":
        cmd = "evb"
    elif method == "WRAMBE":
        cmd = "ewb"
    elif method == "VRAMLE":
        cmd = "evl"
    elif method == "LZ40":
        cmd = "ewl"
    cmd = [LZX,f"-{cmd}",path,path]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def unpackWAD(path,out):
    print("Unpacking WAD...")
    sharpii = TEMPDIR/"Sharpii.exe"
    finalpath = TEMPDIR/path
    finaldir = TEMPDIR/out
    cmd = [sharpii,"WAD","-u",finalpath,finaldir]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def packWAD(path,outwad):
    print("Packing WAD...")
    path = TEMPDIR/path
    outwad = TEMPDIR/outwad
    sharpii = TEMPDIR/"Sharpii.exe"
    cmd = [sharpii,"WAD","-p",path,outwad]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def unpackU8(u8path,u8outputpath):
    print(f"Unpacking {u8path} archive...")
    finalu8path = TEMPDIR/u8path
    finaloutput = TEMPDIR/u8outputpath
    if not finalu8path.exists(): raise FileNotFoundError("u8 archive does not exist")
    with open(finalu8path,"rb") as f:
        u8 = f.read()
    libWiiPy.archive.u8.extract_u8(u8,finaloutput)
def packU8(u8path,u8output): # never an IMET(?)
    print(f"Packing {u8path} archive...")
    u8path = TEMPDIR/u8path
    u8output = TEMPDIR/u8output
    if not u8path.exists(): raise FileNotFoundError("u8 archive does not exist")
    u8 = libWiiPy.archive.u8.pack_u8(u8path,False)
    with open(u8output,"wb") as f:
        f.write(u8)
def downloadIps(url,output,verify=True):
    output = TEMPDIR/output
    print(f"Downloading IPS from {url}...")
    res = requests.get(url,verify=verify,headers={"User-Agent":"-"})
    res.raise_for_status()
    cnt = res.content
    if int.from_bytes(cnt[:5],"big") != IPS_MAGIC: raise ValueError("received IPS patch is invalid")
    with open(output,"wb") as f:
        f.write(cnt)
def applyIps(ipsPatchPath,originalFile,output="samefile"):
    outputprint = ""
    if outputprint == "samefile": outputprint = "to same file"
    else: outputprint = f"({output})"
    print(f"Applying IPS patch to {originalFile} {outputprint}")
    ipsPatchPath = TEMPDIR/ipsPatchPath
    originalFile = TEMPDIR/originalFile
    if output == "samefile":
        output = originalFile.with_name(originalFile.name+".patched")
    else:
        output = TEMPDIR/output
    with open(ipsPatchPath,"rb") as f:
        patch = ips.Patch.load(f.read())
    with open(originalFile,"rb") as old,open(output,"wb") as new:
        patch.apply(old,new)
    if output.name.endswith(".patched"):
        os.replace(output,originalFile)
def createout(infile,outfilename):
    infile = TEMPDIR/infile
    outfilename = PATCHDIR/outfilename
    if not PATCHDIR.is_dir(): PATCHDIR.mkdir(parents=True,exist_ok=True)
    if not infile.is_file(): raise FileNotFoundError("input file does not exist")
    shutil.move(infile,outfilename)
def rmdirSAFE(directory):
    print(f"Removing {directory}...")
    tgt = TEMPDIR/directory
    if tgt.is_dir():
        shutil.rmtree(tgt)
    else: raise FileNotFoundError(f"directory does not exist: {tgt}")
def rmSAFE(file):
    print(f"Removing {file}...")
    tgt = TEMPDIR/file
    if not tgt.is_file(): raise FileNotFoundError(f"File does not exist: {tgt}")
    tgt.unlink()
def renameSAFE(file,newfilename):
    print(f"Renaming {file} to {newfilename}...")
    tgt = TEMPDIR/file
    if not tgt.exists(): raise FileNotFoundError(f"File not found: {tgt}")
    newtgt = tgt.parent/newfilename
    shutil.move(tgt,newtgt)
def seekandreplace(file,offset,size,new):
    file = TEMPDIR/file
    if isinstance(offset,str):
        offset = int(offset,16)
    new = bytes.fromhex(new)
    old = byteseek(file,offset,size)
    bytereplace(file,old,new)
def lz77decompr(file,output="samefile"):
    file = TEMPDIR/file
    if output == "samefile":
        output = file
        fmtprint = "the same file"
    else: 
        fmtprint = f"{output}"
    print(f"LZ77-Decompressing {file} to {fmtprint}...")
    LZ77 = TEMPDIR/"LZ77.exe"
    cmd = [LZ77,"-d",file,output]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def lz77compr(file,output="samefile",algorithm="LZ10"):
    LZ77 = TEMPDIR/"LZ77.exe"
    file = TEMPDIR/file
    if algorithm == "LZ10":
        cmd = "evn"
    elif algorithm == "WRAMNRM":
        cmd = "ewn"
    elif algorithm == "VRAMFAST":
        cmd = "evf"
    elif algorithm == "WRAMFAST":
        cmd = "ewf"
    elif algorithm == "VRAMCUE":
        cmd = "evo"
    elif algorithm == "WRAMCUE":
        cmd = "ewo"
    if output == "samefile":
        fmtprint = "to the same file"
        output = file
    else:
        fmtprint = f"to {output}"
    print(f"LZ77-compressing {file} to {fmtprint}...")
    spcmd = [LZ77,f"-{cmd}",file,output]
    subprocess.run(spcmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
CLIENTALLOW     = {
    "applyIps":applyIps,
    "decompressDOL":decompressDOL,
    "compressDOL":compressDOL,
    "downloadIps":downloadIps,
    "unpackWAD":unpackWAD,
    "packWAD":packWAD,
    "unpackU8":unpackU8,
    "packU8":packU8,
    "lz77decompress":lz77decompr,
    "lz77compress":lz77compr,
    "byteseek":byteseek,
    "bytereplace":bytereplace,
    "textfind":textfind,
    "textreplace":textreplace,
    "rmdir":rmdirSAFE,
    "rename":renameSAFE,
    "sendoutput":createout,
    "rmSAFE":rmSAFE,
    "seekreplace":seekandreplace
}
def __executecmd(stepsJSON):
    variables = {}
    for step in stepsJSON:
        cmdtype = step["type"]
        func = CLIENTALLOW[cmdtype]
        args = {}
        for k,v in step.items():
            if k in ("type","save"):
                continue
            if isinstance(v,str) and v.startswith("$"):
                args[k] = variables[v[1:]]
            else:
                args[k] = v
        result = func(**args)
        if "save" in step:
            variables[step["save"]] = result

def clearscreen():
    if os.name == "nt":
        os.system("cls")
    else:
        os.system("clear")
def __getremoteitemsJSON():
    ret = requests.get(f"{ASSET_BASE}/sel.db",verify=True,timeout=10,headers={"User-Agent":"-"})
    ret.raise_for_status()
    return ret.json()
def __getmd5(file):
    md = md5()
    with open(file,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            md.update(chunk)
    return md.hexdigest()
def __openfileEx(fileMD5,filetype=".wad",tkfileinfo="Installable Wii Channel",fileSHA256=None): # not yet implemented
    while True:
        file = filedialog.askopenfilename(filetypes=[(tkfileinfo,filetype)])
        if not file:
            try:
                input("No file chosen.\nTo exit. press CTRL+C, or press ENTER to try again...")
            except KeyboardInterrupt:
                print("\nExiting...")
                sys.exit(0)
            continue
        with open(file,"rb") as f:
            recvmd5 = __getmd5(file)
        if recvmd5.lower() == fileMD5.lower():
            print("MD5 matches! Proceeding...")
            time.sleep(0.5)
            return file
        print("MD5 mismatch (expected: %s, got: %s)"%(fileMD5.lower(),recvmd5))
        print("Please check if your file is correct and not corrupt.")
def __beginpatch(console,stepsJSON,regions,titleName,fileMD5,version=0,titleId=None,titleInfo=None,filetype=".wad",tkfileinfo="Installable Wii Channel",providedoriginalfile=False,fileSHA256=None):
    clearscreen()
    console = str(console).strip().lower()
    while True:
        clearscreen()
        print("Please choose a region for the patch.")
        available = list(stepsJSON.keys())
        for i,rgn in enumerate(available,1):
            print(f"{i}: {REGIONMAP.get(rgn,rgn)}")
        try:
            sel = int(input("\nYour choice: "))
            if 1 <= sel <= len(available): break
            print("Invalid choice.")
            time.sleep(1.0)
        except ValueError:
            print("Enter a valid number")
            time.sleep(1.0)
    region = available[sel-1]
    if isinstance(fileMD5,dict):
        if region not in fileMD5:
            raise ValueError(f"No MD5 hash found for region: {region}")
        regionMD5 = fileMD5[region]
    else:
        regionMD5 = fileMD5
    if titleInfo is not None:
        print(titleInfo%regionMD5)
    else:
        print("Please provide a %s for %s.\n(MD5: %s)"%(filetype.strip(".").upper(),titleName,regionMD5))
    file = __openfileEx(regionMD5,filetype,tkfileinfo,None)
    TEMPDIR.mkdir(parents=True,exist_ok=True)
    totmp = TEMPDIR/"original.wad"
    shutil.copy2(file,totmp)
    filteredseq = stepsJSON[region]
    __executecmd(filteredseq)
def __getconfig():
    URL = f"{ASSET_BASE}/config.json"
    ret = requests.get(f"{URL}",verify=True,headers={"User-Agent":"-"})
    ret.raise_for_status()
    return ret.json()

def CleanupTemp():
    print("\nCleaning up...")
    def fixreadonly(func,path):
        try:
            os.chmod(path,stat.S_IWRITE)
            func(path)
        except Exception: pass
    if TEMPDIR.exists(): shutil.rmtree(TEMPDIR,onerror=fixreadonly)
def CleanupTempNoOutput():
    def fixreadonly(func,path):
        try:
            os.chmod(path,stat.S_IWRITE)
            func(path)
        except Exception: pass
    if TEMPDIR.exists(): shutil.rmtree(TEMPDIR,onerror=fixreadonly)
def SetRemoteConfig():
    global REMOTE_CONFIG
    REMOTE_CONFIG = __getconfig()
def DownloadRemoteDependencies():
    TEMPDIR.mkdir(parents=True, exist_ok=True)
    for name, url in DEPENDENCIES.items():
        print(f"Downloading {name}...")
        ext = os.path.splitext(url.split("?")[0])[1].lstrip(".")
        path = TEMPDIR/f"{name}.{ext}"
        if path.exists(): continue
        response = requests.get(url,stream=True,verify=True,headers={"User-Agent": "-"})
        response.raise_for_status()
        with open(path, "wb") as f:
            for c in response.iter_content(chunk_size=8192):
                f.write(c)
        if ext == "zip":
            print(f"Extracting {name}...")
            with zip.ZipFile(path, "r") as z:
                z.extractall(TEMPDIR)
            path.unlink()
def SetRemoteDependencies():
    global DEPENDENCIES
    response = requests.get(f"{ASSET_BASE}/dependencies.db",verify=True,headers={"User-Agent":"-"})
    response.raise_for_status()
    DEPENDENCIES = response.json()
def DrawMenu():
    SetRemoteConfig()
    SetRemoteDependencies()
    DownloadRemoteDependencies()
    opt = __getremoteitemsJSON()
    clearscreen()
    while True:
        clearscreen()
        print("Select an option")
        for v in opt:
            print(f"{v['index']}: {v['title']}")
        try:
            sel = int(input("\nYour choice: "))
            if 1 <= sel <= len(opt):
                break
            print("Invalid choice.")
            time.sleep(1)
        except ValueError:
            print("Enter a valid number.")
            time.sleep(1)
    selection = opt[sel-1]
    return __beginpatch(selection["console"],selection["steps"],selection["regions"],selection["title"],selection["fileMD5"],selection["version"],selection["titleId"],selection["titleAdditionalInfo"],selection["filetype"],selection["tkdescription"],selection["originalfileavailable"])
def CheckVersion(GetBool=False):
    r = requests.get(f"{ASSET_BASE}/version.txt",verify=True,headers={"User-Agent":"-"})
    serverversion = r.text
    if GetBool: return serverversion == VERSION
    else: return serverversion
def main():
    clearscreen()
    print("Checking if you're on the latest version...")
    latest = CheckVersion(True)
    versiononserver = CheckVersion(False)
    url = "https://github.com/idkwhere1sthisname/revival-patcher/releases/latest"
    if not latest:
        while True:
            print(f"{FORE.GREEN}A new update is available!{FORE.RESET}")
            print(f"Current version: {FORE.RED}{VERSION}{FORE.RESET}")
            print(f"New version: {FORE.GREEN}{versiononserver}{FORE.RESET}")
            print(f"You can find an updated version at {url}")
            input("Press ENTER to continue with this outdated version or CTRL+C to exit")
            break
    else:
        print("You are on the latest version!")
    DrawMenu()
    CleanupTemp()
    print("All done!")
    print("You can find your patched file in ./patched/")
    input("Press ENTER to exit.")
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        CleanupTemp()
        print("Exiting...")
    except ValueError as e:
        print(f"An error has occurred. Here are some details: {e}")
        CleanupTempNoOutput()
    except FileNotFoundError as e:
        print(f"An error has occurred. Please try again.\nDetails:{e}")
        CleanupTempNoOutput()
    except requests.HTTPError as e:
        print(f"Either a network or server error has occurred.\nPlease check your internet connection and try again.\nDetails: {e}")
        CleanupTempNoOutput()
    except requests.ConnectionError:
        print(f"Either a network or server error has occurred.\nPlease check your internet connection and try again.")
        CleanupTempNoOutput()
    except requests.JSONDecodeError as e:
        print(f"A server error has occurred. Please try again later.\nDetails: {e}")
        CleanupTempNoOutput()
    except TypeError as e:
        print(f"A server error has occurred. Please try again later.\nDetails: {e}")
        CleanupTempNoOutput()
    except Exception as e:
        print(f"An error has occurred.\nDetails: {e}")
        CleanupTempNoOutput()
