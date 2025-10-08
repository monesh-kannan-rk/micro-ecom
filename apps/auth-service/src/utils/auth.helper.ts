import crypto from 'crypto'
import { validationError } from '../../../../packages/error-handler'
import { NextFunction } from 'express'
import redis from '../../../../packages/libs/redis'
import { sendEmail } from './sendEmail.ts'

const emailRegex =  /^(([^<>()[\]\\.,;:\s@"]+(\.[^<>()[\]\\.,;:\s@"]+)*)|.(".+"))@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\])|(([a-zA-Z\-0-9]+\.)+[a-zA-Z]{2,}))$/


export const validateRegisterationData = (data: any, userType: "user" | "seller") => {
    const {name, email, password, phone_number, country} = data

    if(!name || !email || !password || (userType === "seller" && (!phone_number || !country)) ){
        throw new validationError("Missing Required fields")
    }

    if(!emailRegex.test(email)){
        throw new validationError("Invalid email Format")
    }
}

export const checkOtpRestriction = async(email: string, next: NextFunction) => {
    if(await redis.get(`otp_lock:${email}`)){
        return next(new validationError("Account locked due to multiple failed Attempts!, try again after 30 minutes"))
    }
    if(await redis.get(`otp_spam_lock:${email}`)){
        return next(new validationError("Too many OTP requests! please wait 1hour before requesting again."))
    }
    if(await redis.get(`otp_cooldown:${email}`)){
        return next(new validationError("Please Wait 1minute before requesting a new OTP!"))
    }
}

export const trackOtpRequest = async(email: string, next: NextFunction) => {
    const otpRequestKey = `otp_request_count:${email}`;
    let otpRequests = parseInt((await redis.get(otpRequestKey)) || '0')

    if(otpRequests >= 2){
        await redis.set(`otp_spam_lock:${email}`, "locked", "EX", 3600)
        return next(new validationError("Too Many OTP requests. Please wait 1 hour before requesting again"))
    }

    await redis.set(otpRequestKey, otpRequests+1, "EX", 3600)
}

export const sendOtp = async (name: string, email: string, template: string) => {
    const otp = crypto.randomInt(1000, 9999).toString()
    await sendEmail(email, "verify Your Email", template, {name, otp})
    await redis.set(`otp:${email}`, otp, "EX", 300)
    await redis.set(`otp_cooldown:${email}`, "true", "EX", 60)
}