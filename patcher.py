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
import json5
import stat
from hashlib import md5,sha256
import subprocess
from pathlib import Path

REGIONMAP           = {"EUR":"Europe","USA":"USA","JPN":"Japan","KOR":"Korea"}
CONSOLEMAP          = {"RVL":"Wii","TWL":"DSi"}
RVL_COMMON_KEY      = libWiiPy.title.get_common_key(0)
RVL_KOREAN_KEY      = libWiiPy.title.get_common_key(1)
CMPT_KEY            = libWiiPy.title.get_common_key(2)
TWL_COMMON_KEY      = libTWLPy.get_common_key(0)
REMOTE_CONFIG       = {}
APPLOADER           = None
ASSET_BASE          = "https://img.idkwh.ct8.pl/patcher"
# magic
U8_MAGIC            = 0x55AA382D #U8
LZ10_DOL            = 0x11004C43
DCMPR_DOL           = 0x00000100
IPS_MAGIC           = 0x5041544348 #PATCH
APPLOADER_MAGIC     = 0x00000100
RGN_APPL_SEQ_NTSC   = 0x040280021002100028001702800210
RGN_APPL_SEQ_PAL    = 0x08028001E001E000280017028001E0
ERR_001_SEQ         = bytes.fromhex("C0460A4BFED0753C03F80028000000408200") # seek 1 byte forward for actual byte to change

DEPENDENCIES    = {}

VERSION         = "2.0"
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
    if not finalu8path.exists(): raise FileNotFoundError("U8 archive does not exist")
    with open(finalu8path,"rb") as f:
        magic = int.from_bytes(f.read(0x04),"big")
        if magic != U8_MAGIC: raise ValueError("File is not a U8 archive")
        f.seek(0x00)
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
def dlfile(url,output,verify=True):
    output = TEMPDIR/output
    print(f"Downloading file from {url}...")
    res = requests.get(url,verify=verify,headers={"User-Agent":"-"})
    res.raise_for_status()
    cnt = res.content
    with open(output,"wb") as f: f.write(cnt)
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
    if not tgt.exists(): raise FileNotFoundError(f"Target does not exist ({tgt})")
    if not tgt.is_dir(): raise NotADirectoryError(f"Target is not a directory ({tgt})")
    shutil.rmtree(tgt)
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
def copyfile(path,output):
    path = TEMPDIR/path
    output = TEMPDIR/output
    print(f"Copying {path} to {output}...")
    if not path.exists(): raise FileNotFoundError(f"File does not exist ({path})")
    if output.exists(): raise FileExistsError(f"File already exists: {output}")
    shutil.copy2(path,output)
def fakesign(path,output="samefile"):
    title = libWiiPy.title.Title()
    print("Fakesigning WAD...")
    path = TEMPDIR/path
    if output == "samefile": output = path
    else: output = TEMPDIR/output
    if not path.is_file(): raise FileNotFoundError("File is not a WAD or it doesn't exist.")
    with open(path,"rb") as og: wad = og.read()
    title.load_wad(wad)
    title.fakesign()
    with open(output,"wb") as f: f.write(title.dump_wad())
    isFakesigned = title.get_is_fakesigned()
    if not isFakesigned: print("WARNING: WAD hasn't been fakesigned.")
    else: print("Success!")
def regionfree(path,output="samefile"):
    title = libWiiPy.title.Title()
    path = TEMPDIR/path
    print("Making WAD region free...")
    if output == "samefile": output = path
    else: output = TEMPDIR/output
    if not path.is_file(): raise FileNotFoundError("File doesn't exist.")
    with open(path,"rb") as og: wad = og.read()
    title.load_wad(wad)
    title.tmd.region = 0x03
    title.fakesign()
    isFakesigned = title.get_is_fakesigned()
    TmdRegion = title.tmd.region
    if not isFakesigned: print("WARNING: Something went wrong while trying to fakesign the WAD.")
    else: print("Successfully fakesigned WAD.")
    if TmdRegion != 0x03: print("WARNING: TMD region is unchanged (%d)."%(TmdRegion))
    else: print("Successfully made WAD region free (new region: %d)."%(TmdRegion))
    patchedwad = title.dump_wad()
    with open(output,"wb") as f: f.write(patchedwad)
def setAppLoader(AppLoader):
    global APPLOADER
    appltmp = TEMPDIR/AppLoader
    if not appltmp.is_file(): raise FileNotFoundError("File is not an AppLoader or it doesn't exist.")
    with open(appltmp,"rb") as f:
        f.seek(0x00)
        vfy = int.from_bytes(f.read(0x04),"big")
        if vfy != APPLOADER_MAGIC: raise ValueError("File is not an AppLoader")
    APPLOADER = appltmp
def clearError001(output="samefile"):
    if output == "samefile": output = APPLOADER
    else: output = TEMPDIR/output
    with open(APPLOADER,"rb") as f:
        data = bytearray(f.read())
    offset = data.find(ERR_001_SEQ)
    if offset == -1:
        print("WARNING: Error 001 sequence not found")
    else:
        print("Patching Error 001...")
        patchoffset = offset+len(ERR_001_SEQ)
        data[patchoffset] = 0x04
        with open(output,"wb") as f: f.write(data)
def unsetAppLoader():
    global APPLOADER
    APPLOADER = None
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
    "seekreplace":seekandreplace,
    "WADfakesign":fakesign,
    "WADregionfree":regionfree,
    "setAppLoader":setAppLoader,
    "removeError001InAppLoader":clearError001,
    "unsetAppLoader":unsetAppLoader,
    "downloadFile":dlfile,
    "copy":copyfile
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
    return json5.loads(ret.content.decode("utf-8"))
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
                CleanupTempNoOutput()
                sys.exit(0)
            continue
        with open(file,"rb") as f:
            recvmd5 = __getmd5(file)
        if recvmd5.lower() == fileMD5.lower():
            print("MD5 matches! Proceeding...")
            time.sleep(0.5)
            return file
        print("MD5 mismatch (expected: %s, got: %s)"%(fileMD5.upper(),recvmd5.upper()))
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
# unused for now
def __getconfig():
    URL = f"{ASSET_BASE}/config.json"
    ret = requests.get(f"{URL}",verify=True,headers={"User-Agent":"-"})
    ret.raise_for_status()
    return json5.loads(ret.content.decode("utf-8"))

def CleanupTemp():
    print("\nCleaning up...")
    def fixreadonly(func,path):
        try:
            os.chmod(path,stat.S_IWRITE)
            func(path)
        except Exception: pass
    if TEMPDIR.exists(): shutil.rmtree(TEMPDIR,onerror=fixreadonly)
def CleanupPatched():
    print("Cleaning up...")
    def fixreadonly(func,path):
        try:
            os.chmod(path,stat.S_IWRITE)
            func(path)
        except Exception: pass
    if PATCHDIR.exists(): shutil.rmtree(PATCHDIR,onerror=fixreadonly)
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
    DEPENDENCIES = json5.loads(response.content.decode("utf-8"))
def DrawMenu():
    SetRemoteConfig()
    SetRemoteDependencies()
    DownloadRemoteDependencies()
    opt = __getremoteitemsJSON()
    clearscreen()
    while True:
        clearscreen()
        print("Select an option, or press CTRL+C to exit.")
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
def CheckVersion():
    r = requests.get(f"{ASSET_BASE}/version.txt",verify=True,headers={"User-Agent":"-","Accept":"text/plain;q=1.0,*/*;q=0.0","Accept-Charset":"UTF-8;q=1.0,*;q=0.0","Accept-Language":"en-US;q=1.0,en;q=1.0,*;q=.0.0"})
    serverversion = r.text
    if r.headers.get("Content-Type","") != "text/plain": return -1
    else: return serverversion
def main():
    clearscreen()
    print("Checking if you're on the latest version...")
    versiononserver = CheckVersion()
    latest = versiononserver == VERSION
    url = "https://github.com/idkwhere1sthisname/revival-patcher/releases/latest"
    if type(versiononserver) == int:
        while True:
            clearscreen()
            print("Could not get latest version from server.")
            print(f"{FORE.RED}You might be on an older version!{FORE.RESET}")
            print(f"{FORE.GREEN}You can update by downloading the latest release from\n{url}{FORE.RESET}")
            input("or press ENTER to continue with this (maybe) outdated version...")
            break
    else:
        if not latest:
            while True:
                print(f"{FORE.GREEN}A new update is available!{FORE.RESET}")
                print(f"Current version: {FORE.RED}{VERSION}{FORE.RESET}")
                print(f"New version: {FORE.GREEN}{versiononserver}{FORE.RESET}")
                print(f"You can find an updated version at {url}")
                input("Press ENTER to continue with this outdated version or CTRL+C to exit")
                break
        elif latest:
            print("You are on the latest version!")
        else:
            while True:
                clearscreen()
                print("Could not get latest version from server.")
                print(f"{FORE.RED}You might be on an older version!{FORE.RESET}")
                print(f"{FORE.GREEN}You can update by downloading the latest release from {url}{FORE.RESET}")
                input("or press ENTER to continue with this (maybe) outdated version...")
                break
    if PATCHDIR.is_dir():
        ret = None
        while ret not in ["y","n"]:
            clearscreen()
            print("Patched files directory exists.")
            print("To avoid clutter, it is recommended to delete it.")
            print("Do so now? (Y/N)")
            ret = input("Your choice: ").strip().lower()
            if ret not in ["y","n"]:
                print("Invalid input.")
                time.sleep(2.00)
        if ret == "y":
            CleanupPatched()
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
        print(f"Either a server or client error has occurred. Please try again later.\nDetails: {e}")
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
    except KeyError as e:
        print(f"A server error has occurred.\nWait a while and try again later. ({e})")
        CleanupTempNoOutput()
    except Exception as e:
        print(f"An error has occurred.\nDetails: {e}")
        CleanupTempNoOutput()
